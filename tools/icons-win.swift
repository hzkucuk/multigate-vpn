// Windows simgeleri: SF Symbols yalnız Apple platformlarında kullanılabildiği
// için kalkan burada kendi yolumuzla çizilir.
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

/// Kalkan: üstte hafif sivri, yanlar düz, altta yumuşak bir uca iner.
/// `r` kalkanın sığacağı dikdörtgen (AppKit: y yukarı).
func shield(in r: CGRect) -> NSBezierPath {
    // Birim koordinatlar, y aşağı; dikdörtgene çevrilir.
    func p(_ x: CGFloat, _ y: CGFloat) -> NSPoint {
        NSPoint(x: r.minX + x * r.width, y: r.maxY - y * r.height)
    }
    let b = NSBezierPath()
    b.move(to: p(0.5, 0.0))
    b.curve(to: p(1.0, 0.13), controlPoint1: p(0.68, 0.07), controlPoint2: p(0.86, 0.11))
    b.line(to: p(1.0, 0.50))
    b.curve(to: p(0.5, 1.0), controlPoint1: p(1.0, 0.78), controlPoint2: p(0.80, 0.90))
    b.curve(to: p(0.0, 0.50), controlPoint1: p(0.20, 0.90), controlPoint2: p(0.0, 0.78))
    b.line(to: p(0.0, 0.13))
    b.curve(to: p(0.5, 0.0), controlPoint1: p(0.14, 0.11), controlPoint2: p(0.32, 0.07))
    b.close()
    return b
}

/// Yuvarlak köşeli zemin + ortada beyaz kalkan.
func tile(_ r: CGRect, inset: CGFloat, radius: CGFloat, top: NSColor, bottom: NSColor, shieldScale: CGFloat) {
    let t = r.insetBy(dx: inset, dy: inset)
    let path = NSBezierPath(roundedRect: t, xRadius: radius, yRadius: radius)
    NSGradient(colors: [top, bottom])!.draw(in: path, angle: -90)
    let sw = t.width * shieldScale * 0.86
    let sh = t.height * shieldScale
    let s = CGRect(x: t.midX - sw / 2, y: t.midY - sh / 2 - t.height * 0.01, width: sw, height: sh)
    NSColor.white.setFill()
    shield(in: s).fill()
}

/// Üç kol: üç tünel tek bir çıkışta birleşir (tools/icons.swift ile aynı).
/// Birim koordinatlar 100'lük, y aşağı; zeminin karesi (10…90) `t`'ye eşlenir.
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
    tile(r, inset: 0, radius: 6, top: grayTop, bottom: grayBottom, shieldScale: 0.82)
}
png(32, out + "/tray-win-on.png") { r in
    tile(r, inset: 0, radius: 6, top: blueTop, bottom: blueBottom, shieldScale: 0.82)
}
