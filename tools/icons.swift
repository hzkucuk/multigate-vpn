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

/// Üç kol: üç tünel tek bir çıkışta birleşir. Birim koordinatlar 100'lük,
/// y aşağı; zeminin karesi (10…90) `t` dikdörtgenine eşlenir.
func fork(in t: CGRect) {
    let k = t.width / 80
    func p(_ x: CGFloat, _ y: CGFloat) -> NSPoint {
        NSPoint(x: t.minX + (x - 10) * k, y: t.maxY - (y - 10) * k)
    }
    NSColor.white.set()
    let b = NSBezierPath()
    b.lineWidth = 7 * k
    b.lineCapStyle = .round
    b.lineJoinStyle = .round
    b.move(to: p(50, 76)); b.line(to: p(50, 58))
    b.curve(to: p(32, 30), controlPoint1: p(50, 46), controlPoint2: p(32, 46))
    b.move(to: p(50, 58)); b.line(to: p(50, 26))
    b.move(to: p(50, 58))
    b.curve(to: p(68, 30), controlPoint1: p(50, 46), controlPoint2: p(68, 46))
    b.stroke()
    for (x, y, r) in [(32.0, 29.0, 6.5), (50.0, 25.0, 6.5), (68.0, 29.0, 6.5), (50.0, 76.0, 5.5)] {
        let c = p(CGFloat(x), CGFloat(y))
        let rr = CGFloat(r) * k
        NSBezierPath(ovalIn: CGRect(x: c.x - rr, y: c.y - rr, width: 2 * rr, height: 2 * rr)).fill()
    }
}

let forkTop = NSColor(srgbRed: 0.145, green: 0.388, blue: 0.922, alpha: 1)  // #2563EB
let forkBottom = NSColor(srgbRed: 0.090, green: 0.180, blue: 0.478, alpha: 1)  // #172E7A

let out = CommandLine.arguments[1]
// Menü çubuğu (şablon, 22pt @2x = 44px)
png(44, out + "/tray.png") { r in drawCentered(symbol("network.badge.shield.half.filled", 30, .black, weight: .medium), in: r) }
png(44, out + "/tray-on.png") { r in drawCentered(symbol("lock.shield.fill", 30, .black, weight: .medium), in: r) }
// Uygulama ikonu
png(1024, out + "/icon-src.png") { r in
    let inset = r.insetBy(dx: 100, dy: 100)
    let path = NSBezierPath(roundedRect: inset, xRadius: 185, yRadius: 185)
    NSGradient(colors: [forkTop, forkBottom])!.draw(in: path, angle: -90)
    fork(in: inset)
}
