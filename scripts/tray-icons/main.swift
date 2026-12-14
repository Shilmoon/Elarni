import AppKit

// scripts/export-brand-icons builds this with macos/Runner/MenuBarMark.swift.
//   tiles <app-icon.png> <out-dir> <look>=<RRGGBB>...  writes <out-dir>/<look>.png: the app icon with its tile
//     in that color; `off` dims the arch, any other look has "!" in place of the dot.
//   check  fails unless every menu bar look fills its image and `off` dims only the arch.

func fail(_ message: String) -> Never {
  FileHandle.standardError.write(Data((message + "\n").utf8))
  exit(1)
}

func tiles(icon path: String, output: String, colors: [String]) {
  guard let data = FileManager.default.contents(atPath: path), let source = NSBitmapImageRep(data: data)?.cgImage else {
    fail("Cannot read \(path)")
  }
  let width = source.width, height = source.height, sRGB = CGColorSpace(name: CGColorSpace.sRGB)!
  func bitmap() -> CGContext {
    CGContext(data: nil, width: width, height: height, bitsPerComponent: 8, bytesPerRow: width * 4, space: sRGB,
              bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
  }
  let master = bitmap()
  master.draw(source, in: CGRect(x: 0, y: 0, width: width, height: height))
  // The app icon is an opaque tile with a warm white mark: a pixel's brightness gives the mark's coverage.
  let pixels = master.data!.bindMemory(to: UInt8.self, capacity: width * height * 4)
  func brightness(_ x: Int, _ y: Int) -> Double {
    let index = (y * width + x) * 4
    return Double(Int(pixels[index]) + Int(pixels[index + 1]) + Int(pixels[index + 2]))
  }
  // The tile's top row, and the mean of the mark's bright half, even out the master's grain.
  let tile = (0..<width).map { brightness($0, 0) }.reduce(0, +) / Double(width)
  var sum = 0.0, count = 0.0
  for y in 0..<height { for x in 0..<width where brightness(x, y) > (tile + 765) / 2 { sum += brightness(x, y); count += 1 } }
  let white = sum / count
  func coverage(_ x: Int, _ y: Int) -> Double {
    let value = (brightness(x, y) - tile) / (white - tile)
    return value < 0.03 ? 0 : value > 0.97 ? 1 : value
  }
  // The dot is the lowest form on the centre column; it has the standalone mark's size, moved.
  var bottom = height - 1
  while bottom > 0 && coverage(width / 2, bottom) < 0.5 { bottom -= 1 }
  var top = bottom
  while top > 0 && coverage(width / 2, top - 1) >= 0.5 { top -= 1 }
  let centreY = (top + bottom) / 2
  var left = width / 2, right = width / 2
  while left > 0 && coverage(left - 1, centreY) >= 0.5 { left -= 1 }
  while right < width - 1 && coverage(right + 1, centreY) >= 0.5 { right += 1 }
  let dot = MenuBarMark.dot.boundingBox
  let shift = CGPoint(x: CGFloat(left + right) / 2 - dot.midX, y: CGFloat(centreY) - dot.midY)
  let around = dot.offsetBy(dx: shift.x, dy: shift.y).insetBy(dx: -24, dy: -24)
  for entry in colors {
    let parts = entry.split(separator: "=")
    guard parts.count == 2, parts[1].count == 6, let rgb = Int(parts[1], radix: 16) else { fail("Invalid tile \(entry)") }
    let look = String(parts[0]), off = look == "off"
    let colour = [Double(rgb >> 16), Double(rgb >> 8 & 0xFF), Double(rgb & 0xFF)], mark = [245.0, 246, 241]
    let context = bitmap()
    let out = context.data!.bindMemory(to: UInt8.self, capacity: width * height * 4)
    for y in 0..<height {
      for x in 0..<width {
        let inDot = pow((CGFloat(x) - around.midX) / (around.width / 2), 2) + pow((CGFloat(y) - around.midY) / (around.height / 2), 2) <= 1
        let ink = coverage(x, y) * (inDot ? (off ? 1 : 0) : (off ? 0.4 : 1))
        let index = (y * width + x) * 4
        for channel in 0..<3 { out[index + channel] = UInt8((colour[channel] * (1 - ink) + mark[channel] * ink).rounded()) }
        out[index + 3] = 255
      }
    }
    if !off {
      // Bitmap rows run top down; the mark's coordinates do too.
      context.translateBy(x: shift.x, y: CGFloat(height) - shift.y)
      context.scaleBy(x: 1, y: -1)
      context.setFillColor(CGColor(srgbRed: 245 / 255, green: 246 / 255, blue: 241 / 255, alpha: 1))
      context.addPath(MenuBarMark.alert)
      context.fillPath()
    }
    let png = NSBitmapImageRep(cgImage: context.makeImage()!).representation(using: .png, properties: [:])!
    do { try png.write(to: URL(fileURLWithPath: output).appendingPathComponent(look + ".png")) } catch { fail("\(error)") }
  }
}

func check() {
  let size = MenuBarMark.size, ink = MenuBarMark.ink
  var failures: [String] = []
  var looks = [("on", MenuBarMark.image(archAlpha: 1, problem: false)), ("off", MenuBarMark.image(archAlpha: 0.3, problem: false)),
               ("warning", MenuBarMark.image(archAlpha: 1, problem: true)), ("reduced motion", MenuBarMark.image(archAlpha: 0.6, problem: false))]
  looks += MenuBarMark.busyFrames.enumerated().map { ("busy \($0.offset)", $0.element) }
  for scale in [1.0, 2.0] {
    for (name, image) in looks {
      let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int((size.width * scale).rounded(.up)),
        pixelsHigh: Int((size.height * scale).rounded(.up)), bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true,
        isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
      rep.size = NSSize(width: CGFloat(rep.pixelsWide) / scale, height: CGFloat(rep.pixelsHigh) / scale)
      NSGraphicsContext.saveGraphicsState()
      NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
      image.draw(in: NSRect(x: 0, y: rep.size.height - size.height, width: size.width, height: size.height))
      NSGraphicsContext.restoreGraphicsState()
      // The alpha at a point of the standalone mark (master pixels), and the image's ink box.
      func alpha(_ x: CGFloat, _ y: CGFloat) -> CGFloat {
        rep.colorAt(x: Int((x - ink.minX) * size.width / ink.width * scale), y: Int((y - ink.minY) * size.width / ink.width * scale))!.alphaComponent
      }
      var box = (minX: Int.max, minY: Int.max, maxX: -1, maxY: -1)
      for y in 0..<rep.pixelsHigh {
        for x in 0..<rep.pixelsWide where rep.colorAt(x: x, y: y)!.alphaComponent >= 0.1 {
          box = (min(box.minX, x), min(box.minY, y), max(box.maxX, x), max(box.maxY, y))
        }
      }
      let margins = [CGFloat(box.minX) / scale, CGFloat(box.minY) / scale,
                     size.width - CGFloat(box.maxX + 1) / scale, size.height - CGFloat(box.maxY + 1) / scale]
      if box.maxX < 0 || margins.contains(where: { $0 > 0.5 }) { failures.append("\(name) @\(scale)x: ink margins \(margins) pt") }
      // A leg of the arch, the dot's left side, and the "!" bar's place above the dot.
      let found = [alpha(276, 835), alpha(540, 790), alpha(627, 700)]
      let expected: [String: [CGFloat]] = ["on": [1, 1, 0], "off": [0.3, 1, 0], "warning": [1, 0, 1]]
      if scale == 2, let want = expected[name], zip(found, want).contains(where: { abs($0 - $1) > 0.05 }) {
        failures.append("\(name): alpha at arch, dot, bar \(found); expected \(want)")
      }
    }
  }
  // The pulse's frame stays in range for any time, also one before its start.
  let frames = [-0.1, 0, 0.9, 1.8, 1e9].map { MenuBarMark.busyFrame(elapsed: $0) }
  if frames != [0, 0, 16, 0, frames[4]] || !MenuBarMark.busyFrames.indices.contains(frames[4]) {
    failures.append("busy frames at -0.1, 0, 0.9, 1.8 and 1e9 s: \(frames)")
  }
  if !failures.isEmpty { fail(failures.joined(separator: "\n")) }
  print("PASS \(looks.count) menu bar looks fill their \(size.width) x \(size.height) pt image at 1x and 2x")
}

let arguments = CommandLine.arguments
if arguments.count >= 4 && arguments[1] == "tiles" {
  tiles(icon: arguments[2], output: arguments[3], colors: Array(arguments[4...]))
} else if arguments.count == 2 && arguments[1] == "check" {
  check()
} else {
  fail("usage: tray-icons tiles <app-icon.png> <out-dir> <look>=<RRGGBB>... | check")
}
