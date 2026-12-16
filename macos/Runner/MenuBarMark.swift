import AppKit

/// Elarni's menu bar mark, traced from assets/branding/elarni-mark.png in its 1254 px coordinates (y down).
/// The image is the mark's ink box edge to edge, 18 pt wide; the status item adds AppKit's own padding.
/// AppKit only: scripts/export-brand-icons builds it into the tray icon tool too.
enum MenuBarMark {
  static let ink = CGRect(x: 180, y: 381, width: 894, height: 518)
  static let size = NSSize(width: 18, height: 18 * ink.height / ink.width)
  static let arch: CGPath = {
    let path = CGMutablePath()
    path.move(to: CGPoint(x: 180, y: 864))
    path.addArc(center: CGPoint(x: 627, y: 828), radius: 447, startAngle: .pi, endAngle: 2 * .pi, clockwise: false)
    path.addArc(tangent1End: CGPoint(x: 1074, y: 889), tangent2End: CGPoint(x: 882, y: 889), radius: 25)
    path.addArc(tangent1End: CGPoint(x: 882, y: 889), tangent2End: CGPoint(x: 882, y: 805), radius: 25)
    path.addArc(center: CGPoint(x: 627, y: 805), radius: 255, startAngle: 0, endAngle: -.pi, clockwise: true)
    path.addArc(tangent1End: CGPoint(x: 372, y: 889), tangent2End: CGPoint(x: 180, y: 889), radius: 25)
    path.addArc(tangent1End: CGPoint(x: 180, y: 889), tangent2End: CGPoint(x: 180, y: 805), radius: 25)
    path.closeSubpath()
    return path
  }()
  static let dot = CGPath(ellipseIn: CGRect(x: 478, y: 706, width: 296, height: 192), transform: nil)
  /// The "!" that takes the dot's place when the connection needs attention.
  static let alert: CGPath = {
    let path = CGMutablePath()
    path.addRoundedRect(in: CGRect(x: 587, y: 612, width: 80, height: 176), cornerWidth: 40, cornerHeight: 40)
    path.addEllipse(in: CGRect(x: 581, y: 806, width: 92, height: 92))
    return path
  }()

  /// A template image: the system colors it, this keeps the alpha. Drawn on demand, so sharp at any scale.
  static func image(archAlpha: CGFloat, problem: Bool) -> NSImage {
    let image = NSImage(size: size, flipped: true) { rect in
      guard let context = NSGraphicsContext.current?.cgContext else { return false }
      context.scaleBy(x: rect.width / ink.width, y: rect.height / ink.height)
      context.translateBy(x: -ink.minX, y: -ink.minY)
      context.setFillColor(CGColor(gray: 0, alpha: archAlpha))
      context.addPath(arch); context.fillPath()
      context.setFillColor(CGColor(gray: 0, alpha: 1))
      context.addPath(problem ? alert : dot); context.fillPath()
      return true
    }
    image.isTemplate = true
    return image
  }

  /// Connecting: the arch's alpha eases 0.3 -> 1 -> 0.3, 0.9 s each way, one frame per `frameInterval`.
  static let frameInterval: TimeInterval = 0.9 / 16
  static let busyFrames: [NSImage] = (0..<32).map { index in
    let step = CGFloat(index <= 16 ? index : 32 - index) / 16
    return image(archAlpha: 0.3 + 0.7 * (1 - cos(.pi * step)) / 2, problem: false)
  }
  /// The frame `elapsed` seconds into the pulse; a time before its start is its first frame.
  static func busyFrame(elapsed: TimeInterval) -> Int {
    Int(max(0, elapsed) / frameInterval) % busyFrames.count
  }
}
