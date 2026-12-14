import AVFoundation
import CoreImage.CIFilterBuiltins
import CoreML
import ImageIO
import PhotosUI
import SwiftUI
import UniformTypeIdentifiers
import Vision

enum IOSImport {
  static func readText(_ url: URL, limit: Int = 4 * 1024 * 1024) throws -> String {
    guard limit > 0 else { throw IOSAppError.invalidFile }
    let scoped = url.startAccessingSecurityScopedResource()
    defer { if scoped { url.stopAccessingSecurityScopedResource() } }
    if let size = (try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize, size > limit {
      throw IOSAppError.invalidFile
    }
    let file = try FileHandle(forReadingFrom: url)
    defer { try? file.close() }
    var data = Data()
    while let chunk = try file.read(upToCount: min(64 * 1024, limit + 1 - data.count)), !chunk.isEmpty {
      data.append(chunk)
      guard data.count <= limit else { throw IOSAppError.invalidFile }
    }
    guard let text = String(data: data, encoding: .utf8), !text.isEmpty else { throw IOSAppError.invalidFile }
    return text
  }

  private static func loadQRThumbnail(_ data: Data) throws -> CGImage {
    guard data.count <= 24 * 1024 * 1024, let source = CGImageSourceCreateWithData(data as CFData, nil),
          let image = CGImageSourceCreateThumbnailAtIndex(source, 0, [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceThumbnailMaxPixelSize: 2560,
            kCGImageSourceCreateThumbnailWithTransform: true] as CFDictionary) else {
      throw IOSAppError.invalidFile
    }
    return image
  }

  private static func padWithWhiteMargin(_ image: CGImage) -> CGImage? {
    let margin = max(32, min(image.width, image.height) / 5)
    let width = image.width + margin * 2
    let height = image.height + margin * 2
    guard let context = CGContext(
      data: nil,
      width: width,
      height: height,
      bitsPerComponent: 8,
      bytesPerRow: 0,
      space: CGColorSpaceCreateDeviceRGB(),
      bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    ) else { return nil }
    context.setFillColor(UIColor(AppPalette.paper).cgColor)
    context.fill(CGRect(x: 0, y: 0, width: width, height: height))
    context.interpolationQuality = .none
    context.draw(image, in: CGRect(x: margin, y: margin, width: image.width, height: image.height))
    return context.makeImage()
  }

  /// Pure-CPU Core Image QR decoder used when Vision fails or returns no results (such as headless
  /// CI Simulator VMs without GPU/E5RT support). Retries with a white quiet zone for tight-cropped QR images.
  static func decodeQRWithCoreImage(_ image: CGImage) -> Set<String> {
    let context = CIContext(options: [.useSoftwareRenderer: true])
    guard let detector = CIDetector(
      ofType: CIDetectorTypeQRCode,
      context: context,
      options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]
    ) else { return [] }
    func detect(_ candidate: CGImage) -> Set<String> {
      Set(detector.features(in: CIImage(cgImage: candidate))
        .compactMap { ($0 as? CIQRCodeFeature)?.messageString }
        .filter { !$0.isEmpty })
    }
    let direct = detect(image)
    if !direct.isEmpty { return direct }
    guard let padded = padWithWhiteMargin(image) else { return [] }
    return detect(padded)
  }

  static func decodeQRWithCoreImage(_ data: Data) throws -> String {
    let image = try loadQRThumbnail(data)
    let values = decodeQRWithCoreImage(image)
    guard !values.isEmpty else { throw IOSAppError.invalidFile }
    return values.sorted().joined(separator: "\n")
  }

  static func decodeQR(_ data: Data) async throws -> String {
    try await Task.detached(priority: .userInitiated) {
      let image = try loadQRThumbnail(data)
      let request = VNDetectBarcodesRequest(); request.symbologies = [.qr]
#if targetEnvironment(simulator)
      // Prefer CPU compute in Simulator VMs where Vision's neural/GPU compiler may be unavailable.
      if let stageDevices = try? request.supportedComputeStageDevices {
        for (stage, devices) in stageDevices {
          if let cpu = devices.first(where: { if case .cpu = $0 { return true }; return false }) {
            request.setComputeDevice(cpu, for: stage)
          }
        }
      }
#endif
      var values: Set<String> = []
      var visionError: Error?
      do {
        try VNImageRequestHandler(cgImage: image).perform([request])
        values = Set((request.results ?? []).compactMap(\.payloadStringValue).filter { !$0.isEmpty })
      } catch {
        visionError = error
      }
#if targetEnvironment(simulator)
      let shouldTryCoreImage = values.isEmpty
#else
      let shouldTryCoreImage = visionError != nil
#endif
      if shouldTryCoreImage {
        // Fall back to CPU Core Image when Vision throws (or yields no codes in Simulator VMs).
        values = decodeQRWithCoreImage(image)
      }
      guard !values.isEmpty else { throw visionError ?? IOSAppError.invalidFile }
      return values.sorted().joined(separator: "\n")
    }.value
  }

  @MainActor static func qr(_ text: String) -> UIImage? {
    let generator = CIFilter.qrCodeGenerator()
    generator.message = Data(text.utf8)
    guard let output = generator.outputImage?.transformed(by: CGAffineTransform(scaleX: 8, y: 8)) else { return nil }
    if let image = CIContext().createCGImage(output, from: output.extent) {
      return UIImage(cgImage: image)
    }
    guard let image = CIContext(options: [.useSoftwareRenderer: true]).createCGImage(output, from: output.extent) else {
      return nil
    }
    return UIImage(cgImage: image)
  }
}

struct TextFile: FileDocument {
  static var readableContentTypes: [UTType] { [.plainText, .json, .data] }
  var text: String
  init(_ text: String) { self.text = text }
  init(configuration: ReadConfiguration) throws {
    guard let data = configuration.file.regularFileContents, let value = String(data: data, encoding: .utf8) else { throw IOSAppError.invalidFile }
    text = value
  }
  func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper { FileWrapper(regularFileWithContents: Data(text.utf8)) }
}

/// A recording ZIP already on disk, saved through the Files exporter.
struct RecordingFile: FileDocument {
  static var readableContentTypes: [UTType] { [.zip] }
  var url: URL?
  init(url: URL? = nil) { self.url = url }
  init(configuration: ReadConfiguration) throws { throw IOSAppError.invalidFile }
  func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
    guard let url else { throw IOSAppError.recordingFailed }
    return try FileWrapper(url: url)
  }
}

struct SharedText: Identifiable { let id = UUID(); let title: String; let text: String }

struct ShareView: View {
  let item: SharedText
  @Environment(IOSAppModel.self) private var model
  @Environment(\.dismiss) private var dismiss
  @State private var exporting = false
  @State private var copied = false
  @State private var qr: UIImage?
  @State private var qrLoaded = false
  var body: some View {
    NavigationStack {
      AppList {
        Section {
          if let image = qr {
            Image(uiImage: image).interpolation(.none).resizable().scaledToFit()
              .padding(16).background(AppPalette.paper).clipShape(.rect(cornerRadius: 12))
              .accessibilityLabel("QR code for \(item.title)")
          } else if qrLoaded { Text("This configuration is too large for a single QR code. Copy it or save it to Files.").foregroundStyle(AppPalette.secondary) }
        } footer: { Text("This export may contain private server credentials. Share it only with people you trust.") }
        Section {
          AppActionRow(copied ? String(localized: "Copied") : String(localized: "Copy"), systemImage: "doc.on.doc") { UIPasteboard.general.setItems([[UIPasteboard.typeAutomatic: item.text]], options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(120)]); copied = true }
          ShareLink(item: item.text) { Label("Share", systemImage: "square.and.arrow.up") }.appActionTint()
          if let qr {
            // Scanners need a light margin around the code.
            let image = Image(uiImage: UIGraphicsImageRenderer(size: CGSize(width: qr.size.width + 64, height: qr.size.height + 64)).image { context in
              UIColor(AppPalette.paper).setFill(); context.fill(context.format.bounds); qr.draw(at: CGPoint(x: 32, y: 32))
            })
            ShareLink(item: image, preview: SharePreview(item.title, image: image)) { Label("Share QR code", systemImage: "qrcode") }.appActionTint()
          }
          AppActionRow("Save to Files", systemImage: "folder") { exporting = true }
        }
      }
      .navigationTitle(item.title).navigationBarTitleDisplayMode(.inline)
      .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() }.appConfirmButton() } }
      .onAppear {
        if !qrLoaded {
          qr = IOSImport.qr(item.text)
          qrLoaded = true
        }
      }
      .onDisappear {
        qr = nil
        qrLoaded = false
      }
      .fileExporter(isPresented: $exporting, document: TextFile(item.text), contentType: .plainText, defaultFilename: "Elarni-export") { result in
        if case .failure(let error) = result { model.show(error) }
      }.appErrors()
    }
  }
}

struct QRScannerView: View {
  static var cameraUnavailable: String { String(localized: "The camera is unavailable. Import a QR image instead.") }
  /// Only a denial is something the user can change in Settings; a restricted camera is not.
  static func accessFailure(_ status: AVAuthorizationStatus) -> (message: String, openSettings: Bool) {
    status == .denied
      ? (String(localized: "Allow camera access in Settings to scan a QR code, or import an image."), true)
      : (cameraUnavailable, false)
  }
  let completion: (String) -> Void
  @Environment(IOSAppModel.self) private var model
  @Environment(\.dismiss) private var dismiss
  @State private var message: String?
  @State private var permissionDenied = false
  @State private var photo: PhotosPickerItem?
  @State private var decoding = false
  @State private var delivered = false
  @State private var imageError = false
  var body: some View {
    NavigationStack {
      ZStack {
        CameraScanner(message: $message, permissionDenied: $permissionDenied) { value in finish(value) }.ignoresSafeArea(edges: .bottom)
        VStack {
          Spacer()
          Text(message ?? String(localized: "Point the camera at a configuration QR code."))
            .font(.callout).multilineTextAlignment(.center).padding().background(.regularMaterial, in: .rect(cornerRadius: 16)).padding()
          if permissionDenied { Link("Open Settings", destination: URL(string: UIApplication.openSettingsURLString)!).buttonStyle(.borderedProminent).tint(appFill(model.preferences.accent)).foregroundStyle(AppPalette.onAccent).padding(.bottom) }
        }
      }
      .navigationTitle("Scan QR code").navigationBarTitleDisplayMode(.inline)
      .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
      .toolbar {
        ToolbarItem(placement: .topBarTrailing) {
          PhotosPicker(selection: $photo, matching: .images) {
            Image(systemName: "photo").frame(width: 44, height: 44)
          }.appToolbarIcon().accessibilityLabel("Import QR image").accessibilityIdentifier("qrImage").disabled(decoding || delivered)
        }
      }
      .overlay { if decoding { ProgressView("Reading QR image…").padding().background(.regularMaterial, in: .rect(cornerRadius: 12)) } }
      .task(id: photo) {
        guard let photo else { return }
        decoding = true
        defer { decoding = false; self.photo = nil }
        do {
          guard let data = try await photo.loadTransferable(type: Data.self) else { throw IOSAppError.invalidFile }
          let text = try await IOSImport.decodeQR(data)
          try Task.checkCancellation()
          finish(text)
        } catch is CancellationError {} catch { imageError = true }
      }
      .alert("Couldn’t read QR image", isPresented: $imageError) { Button("OK", role: .cancel) {} }
        message: { Text("Choose an image containing a configuration QR code, or scan with the camera.") }
    }
  }
  private func finish(_ text: String) {
    guard !delivered else { return }
    delivered = true; completion(text); dismiss()
  }
}

private struct CameraScanner: UIViewControllerRepresentable {
  @Binding var message: String?
  @Binding var permissionDenied: Bool
  let completion: (String) -> Void
  func makeUIViewController(context: Context) -> ScannerController {
    let controller = ScannerController()
    controller.onMessage = { text, denied in message = text; permissionDenied = denied }
    controller.onValue = completion
    return controller
  }
  func updateUIViewController(_ uiViewController: ScannerController, context: Context) {}
  static func dismantleUIViewController(_ uiViewController: ScannerController, coordinator: ()) { uiViewController.stop() }
}

private final class ScannerController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
  let session = AVCaptureSession()
  let queue = DispatchQueue(label: "elarni.ios.camera")
  var onMessage: ((String, Bool) -> Void)?
  var onValue: ((String) -> Void)?
  var preview: AVCaptureVideoPreviewLayer?
  private var stopped = false // Main thread, including permission callbacks.
  private var delivered = false
  override func viewDidLoad() {
    super.viewDidLoad(); view.backgroundColor = UIColor(AppPalette.shadow)
    AVCaptureDevice.requestAccess(for: .video) { [weak self] allowed in
      DispatchQueue.main.async {
        guard let self, !self.stopped else { return }
        guard allowed else {
          let failure = QRScannerView.accessFailure(AVCaptureDevice.authorizationStatus(for: .video))
          self.onMessage?(failure.message, failure.openSettings); return
        }
        self.configure()
      }
    }
  }
  private func configure() {
    do {
      guard let camera = AVCaptureDevice.default(for: .video) else { throw IOSAppError.invalidFile }
      let input = try AVCaptureDeviceInput(device: camera)
      let output = AVCaptureMetadataOutput()
      guard session.canAddInput(input), session.canAddOutput(output) else { throw IOSAppError.invalidFile }
      session.addInput(input); session.addOutput(output)
      output.setMetadataObjectsDelegate(self, queue: .main); output.metadataObjectTypes = [.qr]
      let layer = AVCaptureVideoPreviewLayer(session: session); layer.videoGravity = .resizeAspectFill
      layer.frame = view.bounds; view.layer.addSublayer(layer); preview = layer
      queue.async { [session] in session.startRunning() }
    } catch { onMessage?(QRScannerView.cameraUnavailable, false) }
  }
  override func viewDidLayoutSubviews() { super.viewDidLayoutSubviews(); preview?.frame = view.bounds }
  func stop() { stopped = true; queue.async { [session] in session.stopRunning() } }
  func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from connection: AVCaptureConnection) {
    guard !delivered, !stopped, let value = (objects.first as? AVMetadataMachineReadableCodeObject)?.stringValue else { return }
    delivered = true; stop(); onValue?(value)
  }
}
