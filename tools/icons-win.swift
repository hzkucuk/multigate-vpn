// Windows simgeleri (uygulama ve bildirim alanı): üç kol, kendi yolumuzla çizilir.
// Kullanım: swift tools/icons-win.swift src-tauri/icons
import AppKit

func png(_ size: Int, _ path: String, _ draw: (CGRect) -> Void) {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: size, pixelsHigh: size, bitsPerSample: 8,
                               samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
                               bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    NSGraphicsContext.current!.imageInterpolation = .high
    draw(CGRect(x: 0, y: 0, width: size, height: size))
    NSGraphicsContext.restoreGraphicsState()
    try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: path))
}

/// Üç kol: üç tünel tek bir çıkışta birleşir (tools/icons.swift ile aynı).
/// Birim koordinatlar 100'lük, y aşağı; zeminin karesi (10…90) `t`'ye eşlenir.
/// `lo…hi` birim aralığı `t`'ye yayılır: küçük simgelerde glif kareyi daha çok doldursun.
/// `weight` çizgiyi ve noktaları kalınlaştırır (16 px bildirim alanı için).
func fork(in t: CGRect, from lo: CGFloat = 10, to hi: CGFloat = 90, color: NSColor = .white, weight: CGFloat = 1) {
    let k = t.width / (hi - lo)
    func p(_ x: CGFloat, _ y: CGFloat) -> NSPoint {
        NSPoint(x: t.minX + (x - lo) * k, y: t.maxY - (y - lo) * k)
    }
    color.set()
    let b = NSBezierPath()
    b.lineWidth = 7 * k * weight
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
        let rr = CGFloat(r) * k * weight
        NSBezierPath(ovalIn: CGRect(x: c.x - rr, y: c.y - rr, width: 2 * rr, height: 2 * rr)).fill()
    }
}

let forkTop = NSColor(srgbRed: 0.145, green: 0.388, blue: 0.922, alpha: 1)  // #2563EB
let forkBottom = NSColor(srgbRed: 0.090, green: 0.180, blue: 0.478, alpha: 1)  // #172E7A

let blueTop = NSColor(srgbRed: 0.20, green: 0.55, blue: 0.98, alpha: 1)
let blueBottom = NSColor(srgbRed: 0.05, green: 0.25, blue: 0.62, alpha: 1)
let grayTop = NSColor(srgbRed: 0.47, green: 0.51, blue: 0.57, alpha: 1)
let grayBottom = NSColor(srgbRed: 0.30, green: 0.33, blue: 0.38, alpha: 1)

let out = CommandLine.arguments[1]
// Uygulama ikonu kaynağı (icon.ico buradan üretilir).
png(1024, out + "/icon-win-src.png") { r in
    let t = r.insetBy(dx: 40, dy: 40)
    NSGradient(colors: [forkTop, forkBottom])!.draw(in: NSBezierPath(roundedRect: t, xRadius: 200, yRadius: 200), angle: -90)
    fork(in: t)
}
// Bildirim alanı: 32 px (Windows %100'de 16, %200'de 32 gösterir).
png(32, out + "/tray-win.png") { r in
    NSGradient(colors: [grayTop, grayBottom])!.draw(in: NSBezierPath(roundedRect: r, xRadius: 6, yRadius: 6), angle: -90)
    fork(in: r.insetBy(dx: 1, dy: 1), from: 18, to: 82, weight: 1.4)
}
png(32, out + "/tray-win-on.png") { r in
    NSGradient(colors: [blueTop, blueBottom])!.draw(in: NSBezierPath(roundedRect: r, xRadius: 6, yRadius: 6), angle: -90)
    fork(in: r.insetBy(dx: 1, dy: 1), from: 18, to: 82, weight: 1.4)
}
