//! Menü çubuğu simgesi: bağlıyken mavi kalkan ve sağ alt köşede bağlantı
//! sayısını gösteren renkli bir rozet. Rozet çalışma anında çizilir.
//! Windows'ta simge zaten renkli (mavi zemin, beyaz kalkan); rozet boyamadan
//! üstüne çizilir. Bağlanırken rozet yerine dönen bir yay çizilir.

use tauri::image::Image;

const SHIELD: [u8; 3] = [0x0A, 0x84, 0xFF];
const GREEN: [u8; 3] = [0x30, 0xD1, 0x58];
const ORANGE: [u8; 3] = [0xFF, 0x9F, 0x0A];

/// 5x7 rakamlar; son eleman "+" (9'dan fazlası için).
const GLYPHS: [[u8; 7]; 11] = [
    [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
    [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
    [0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F],
    [0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E],
    [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
    [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
    [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
    [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
    [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
    [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
    [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
];

/// `shield_png`'deki şekli maviye boyar ve üstüne `count` rozetini çizer.
/// `warn` doğruysa rozet turuncu olur.
#[cfg_attr(windows, allow(dead_code))]
pub fn render(shield_png: &[u8], count: usize, warn: bool) -> Option<Image<'static>> {
    draw(shield_png, count, warn, true)
}

/// Renkli simgenin üstüne rozeti çizer; simgenin renklerine dokunmaz.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn render_over(icon_png: &[u8], count: usize, warn: bool) -> Option<Image<'static>> {
    draw(icon_png, count, warn, false)
}

/// "Bağlanıyor" animasyonunun kare sayısı (bir tam tur).
pub const SPIN_FRAMES: usize = 12;

/// Bağlanırken: rozet yerinde mavi bir daire ve içinde dönen, kuyruğu solan
/// beyaz bir yay (sayı rozetiyle aynı yapı: açık ve koyu zeminde görünür).
/// `frame` arttıkça yay saat yönünde döner; `recolor` macOS'taki tek renkli
/// simge içindir.
pub fn spinner(png: &[u8], frame: usize, recolor: bool) -> Option<Image<'static>> {
    let base = Image::from_bytes(png).ok()?;
    let (w, h) = (base.width() as usize, base.height() as usize);
    let mut px = base.rgba().to_vec();
    if recolor {
        for p in px.as_chunks_mut::<4>().0 {
            p[..3].copy_from_slice(&SHIELD);
        }
    }
    let r = w as f32 * if recolor { 0.25 } else { 0.33 };
    let (cx, cy) = (w as f32 - r - 0.5, h as f32 - r - 0.5);
    let outer = r * 0.78;
    let thick = (r * 0.32).max(1.5);
    let tau = std::f32::consts::TAU;
    let head = (frame % SPIN_FRAMES) as f32 * tau / SPIN_FRAMES as f32;
    let span = tau * 0.75;
    for y in 0..h {
        for x in 0..w {
            let (dx, dy) = (x as f32 + 0.5 - cx, y as f32 + 0.5 - cy);
            let d = (dx * dx + dy * dy).sqrt();
            let i = (y * w + x) * 4;
            // Dairenin çevresinde ince bir boşluk: simgeden ayrılsın.
            let gap = (r + 2.5 - d).clamp(0.0, 1.0);
            px[i + 3] = (px[i + 3] as f32 * (1.0 - gap)) as u8;
            let cover = (r + 0.5 - d).clamp(0.0, 1.0);
            if cover <= 0.0 {
                continue;
            }
            let mut c = [SHIELD[0] as f32, SHIELD[1] as f32, SHIELD[2] as f32];
            // Halka, kenarları yumuşak; kuyruk başa göre solar.
            let ring =
                (outer + 0.5 - d).clamp(0.0, 1.0) * (d - (outer - thick) + 0.5).clamp(0.0, 1.0);
            let behind = (head - dy.atan2(dx)).rem_euclid(tau);
            if ring > 0.0 && behind <= span {
                let a = ring * (1.0 - behind / span).max(0.2);
                for v in &mut c {
                    *v += (255.0 - *v) * a;
                }
            }
            px[i..i + 3].copy_from_slice(&c.map(|v| v as u8));
            px[i + 3] = px[i + 3].max((cover * 255.0) as u8);
        }
    }
    Some(Image::new_owned(px, w as u32, h as u32))
}

fn draw(png: &[u8], count: usize, warn: bool, recolor: bool) -> Option<Image<'static>> {
    let base = Image::from_bytes(png).ok()?;
    let (w, h) = (base.width() as usize, base.height() as usize);
    let mut px = base.rgba().to_vec();
    if recolor {
        for p in px.as_chunks_mut::<4>().0 {
            p[..3].copy_from_slice(&SHIELD);
        }
    }

    // Windows simgeyi 16 piksele küçültür: rozet ve rakam orada da okunsun
    // diye renkli (Windows) simgede daha büyük çizilir.
    let r = w as f32 * if recolor { 0.25 } else { 0.33 };
    let (cx, cy) = (w as f32 - r - 0.5, h as f32 - r - 0.5);
    let color = if warn { ORANGE } else { GREEN };
    for y in 0..h {
        for x in 0..w {
            let d = ((x as f32 + 0.5 - cx).powi(2) + (y as f32 + 0.5 - cy).powi(2)).sqrt();
            let i = (y * w + x) * 4;
            // Rozetin çevresinde ince bir boşluk: kalkandan ayrılsın.
            let gap = (r + 2.5 - d).clamp(0.0, 1.0);
            px[i + 3] = (px[i + 3] as f32 * (1.0 - gap)) as u8;
            let cover = (r + 0.5 - d).clamp(0.0, 1.0);
            if cover > 0.0 {
                px[i..i + 3].copy_from_slice(&color);
                px[i + 3] = px[i + 3].max((cover * 255.0) as u8);
            }
        }
    }

    let glyph = &GLYPHS[count.min(10)];
    let scale = if recolor {
        (w / 22).max(1)
    } else {
        (w / 16).max(1)
    };
    let (gw, gh) = (5 * scale, 7 * scale);
    let ox = (cx - gw as f32 / 2.0).round() as usize;
    let oy = (cy - gh as f32 / 2.0).round() as usize;
    for (row, bits) in glyph.iter().enumerate() {
        for col in 0..5 {
            if bits & (0x10 >> col) == 0 {
                continue;
            }
            for dy in 0..scale {
                for dx in 0..scale {
                    let (x, y) = (ox + col * scale + dx, oy + row * scale + dy);
                    if x < w && y < h {
                        let i = (y * w + x) * 4;
                        px[i..i + 4].copy_from_slice(&[255, 255, 255, 255]);
                    }
                }
            }
        }
    }
    Some(Image::new_owned(px, w as u32, h as u32))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHIELD_PNG: &[u8] = include_bytes!("../icons/tray-on.png");

    fn pixel(img: &Image, x: u32, y: u32) -> [u8; 4] {
        let i = ((y * img.width() + x) * 4) as usize;
        img.rgba()[i..i + 4].try_into().unwrap()
    }

    #[test]
    fn badge_is_green_or_orange() {
        let ok = render(SHIELD_PNG, 2, false).unwrap();
        let warn = render(SHIELD_PNG, 2, true).unwrap();
        let (w, h) = (ok.width(), ok.height());
        // Rozetin sol üst kenarına yakın, rakamın dışında kalan bir nokta.
        let (x, y) = (w - w / 4 - 1, h - w / 2 + 2);
        assert_eq!(pixel(&ok, x, y), [GREEN[0], GREEN[1], GREEN[2], 255]);
        assert_eq!(pixel(&warn, x, y), [ORANGE[0], ORANGE[1], ORANGE[2], 255]);
    }

    #[test]
    fn windows_icon_keeps_its_colors() {
        const WIN_PNG: &[u8] = include_bytes!("../icons/tray-win-on.png");
        let base = Image::from_bytes(WIN_PNG).unwrap();
        let img = render_over(WIN_PNG, 1, false).unwrap();
        // Sol üst köşe rozetten uzak: zemin rengi korunur.
        let (x, y) = (base.width() / 3, base.height() / 3);
        assert_eq!(pixel(&img, x, y), pixel(&base, x, y));
        let (w, h) = (img.width(), img.height());
        let (bx, by) = (w - w / 4 - 1, h - w / 2 + 2);
        assert_eq!(pixel(&img, bx, by), [GREEN[0], GREEN[1], GREEN[2], 255]);
    }

    #[test]
    fn spinner_frames_rotate_and_loop() {
        let a = spinner(SHIELD_PNG, 0, true).unwrap();
        let b = spinner(SHIELD_PNG, 3, true).unwrap();
        assert_ne!(a.rgba(), b.rgba());
        let again = spinner(SHIELD_PNG, SPIN_FRAMES, true).unwrap();
        assert_eq!(a.rgba(), again.rgba());
        const WIN_PNG: &[u8] = include_bytes!("../icons/tray-win-on.png");
        assert!(spinner(WIN_PNG, 1, false).is_some());
    }

    #[test]
    fn different_counts_draw_different_digits() {
        let one = render(SHIELD_PNG, 1, false).unwrap();
        let two = render(SHIELD_PNG, 2, false).unwrap();
        let many = render(SHIELD_PNG, 42, false).unwrap();
        assert_ne!(one.rgba(), two.rgba());
        assert_ne!(two.rgba(), many.rgba());
        assert_eq!(many.rgba(), render(SHIELD_PNG, 10, false).unwrap().rgba());
    }
}
