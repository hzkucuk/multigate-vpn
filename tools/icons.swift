import AppKit

func png(_ size: Int, _ path: String, _ draw: (CGRect) -> Void) {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: size, pixelsHigh: size, bitsPerSample: 8,
                               samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
                               bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    draw(CGRect(x: 0, y: 0, width: size, height: size))
    NSGraphicsContext.restoreGraphicsState()
    try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: path))
}

func symbol(_ name: String, _ pt: CGFloat, _ color: NSColor, weight: NSFont.Weight = .semibold) -> NSImage {
    let cfg = NSImage.SymbolConfiguration(pointSize: pt, weight: weight)
        .applying(NSImage.SymbolConfiguration(paletteColors: [color]))
    return NSImage(systemSymbolName: name, accessibilityDescription: nil)!.withSymbolConfiguration(cfg)!
}

func drawCentered(_ img: NSImage, in r: CGRect, dy: CGFloat = 0) {
    let s = img.size
    img.draw(in: CGRect(x: r.midX - s.width / 2, y: r.midY - s.height / 2 + dy, width: s.width, height: s.height))
}

let out = CommandLine.arguments[1]
// Menü çubuğu (şablon, 22pt @2x = 44px)
png(44, out + "/tray.png") { r in drawCentered(symbol("network.badge.shield.half.filled", 30, .black, weight: .medium), in: r) }
png(44, out + "/tray-on.png") { r in drawCentered(symbol("lock.shield.fill", 30, .black, weight: .medium), in: r) }
// Uygulama ikonu
png(1024, out + "/icon-src.png") { r in
    let inset = r.insetBy(dx: 100, dy: 100)
    let path = NSBezierPath(roundedRect: inset, xRadius: 185, yRadius: 185)
    NSGradient(colors: [NSColor(srgbRed: 0.20, green: 0.55, blue: 0.98, alpha: 1),
                        NSColor(srgbRed: 0.05, green: 0.25, blue: 0.62, alpha: 1)])!.draw(in: path, angle: -90)
    drawCentered(symbol("lock.shield.fill", 430, .white, weight: .regular), in: inset, dy: 10)
}
