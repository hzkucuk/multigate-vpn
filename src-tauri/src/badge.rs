//! Menü çubuğu simgesi. Bağlıyken üç oktan yukarı doğru sürekli yeşil bir ışık
//! akar ve bağlantı sayısı renkli bir rozette gösterilir. Bütün kareler çalışma
//! anında çizilir.
//!
//! macOS'ta tek renkli simge maviye boyanır; rozet okların üstüne binmeden
//! sağına konur (menü çubuğu kareden geniş simge kabul eder). Windows yalnız
//! kare simge kabul eder: renkli simgenin sağ alt köşesine çizilir.
//! Bağlanırken rozetin yerinde dönen bir yay vardır.

use tauri::image::Image;

type Rgb = [u8; 3];

const BLUE: Rgb = [0x0A, 0x84, 0xFF];
const GREEN: Rgb = [0x30, 0xD1, 0x58];
const ORANGE: Rgb = [0xFF, 0x9F, 0x0A];
/// Rozetteki rakam: parlak zeminde beyazdan çok daha okunur.
const INK: Rgb = [0x04, 0x20, 0x0D];
const LIGHT: Rgb = [0x5A, 0xFF, 0x8C];
/// Windows'ta beyaz oklar ışık görünsün diye bu tona çekilir.
const WIN_ARROWS: Rgb = [0x78, 0xB9, 0xFF];

/// "Bağlanıyor" animasyonunun kare sayısı (bir tam tur).
pub const SPIN_FRAMES: usize = 12;
/// Işığın bir kez yükselmesinin kare sayısı (80 ms'lik karelerle 2 saniye).
pub const FLOW_FRAMES: usize = 25;

/// Rozetin ölçüleri, 44 piksellik macOS simgesine göre.
const PILL_X: f32 = 43.0;
const PILL_W: f32 = 30.0;
const PILL_W_WIDE: f32 = 42.0;
const PILL_H: f32 = 34.0;

/// Bağlı simge: `frame` arttıkça ışık yükselir. `warn` rozeti turuncu yapar;
/// `recolor` macOS'taki tek renkli simge içindir.
pub fn connected(
    png: &[u8],
    count: usize,
    warn: bool,
    frame: usize,
    recolor: bool,
) -> Option<Image<'static>> {
    let base = Image::from_bytes(png).ok()?;
    let color = if warn { ORANGE } else { GREEN };
    let wide = count > 9;
    let phase = (frame % FLOW_FRAMES) as f32 / FLOW_FRAMES as f32;
    let k = base.height() as f32 / 44.0;
    let pill = if wide { PILL_W_WIDE } else { PILL_W };
    let mut c = Canvas::new(&base, recolor, pill, Some(phase));
    let (cx, cy, size) = if recolor {
        let (cx, cy) = ((PILL_X + pill / 2.0) * k, c.h as f32 / 2.0);
        let half = (pill / 2.0 * k, PILL_H / 2.0 * k);
        c.fill(color, |x, y| rounded_rect(x - cx, y - cy, half, 10.0 * k));
        (cx, cy, k)
    } else {
        let (cx, cy, r) = c.corner_disc();
        c.cut(|x, y| (x - cx).hypot(y - cy) - r - 1.5);
        c.fill(color, |x, y| (x - cx).hypot(y - cy) - r);
        (cx, cy, c.h as f32 / 49.0)
    };
    if wide {
        let s = size * 0.78;
        c.glyph(9, cx - 8.0 * s, cy, s);
        c.glyph(10, cx + 9.0 * s, cy, s);
    } else {
        c.glyph(count, cx, cy, size);
    }
    Some(c.into_image())
}

/// Bağlanırken: rozetin yerinde mavi bir daire ve içinde saat yönünde dönen,
/// kuyruğu solan beyaz bir yay.
pub fn spinner(png: &[u8], frame: usize, recolor: bool) -> Option<Image<'static>> {
    let base = Image::from_bytes(png).ok()?;
    let mut c = Canvas::new(&base, recolor, PILL_W, None);
    let (cx, cy, r) = if recolor {
        let k = c.h as f32 / 44.0;
        (
            (PILL_X + PILL_W / 2.0) * k,
            c.h as f32 / 2.0,
            PILL_W / 2.0 * k,
        )
    } else {
        let d = c.corner_disc();
        c.cut(|x, y| (x - d.0).hypot(y - d.1) - d.2 - 1.5);
        d
    };
    c.fill(BLUE, |x, y| (x - cx).hypot(y - cy) - r);

    let outer = r * 0.78;
    let thick = (r * 0.32).max(1.5);
    let tau = std::f32::consts::TAU;
    let head = (frame % SPIN_FRAMES) as f32 * tau / SPIN_FRAMES as f32;
    let span = tau * 0.75;
    c.blend([255; 3], |x, y| {
        let (dx, dy) = (x - cx, y - cy);
        let d = dx.hypot(dy);
        let ring = cover(d - outer) * cover(outer - thick - d);
        let behind = (head - dy.atan2(dx)).rem_euclid(tau);
        if behind <= span {
            ring * (1.0 - behind / span).max(0.2)
        } else {
            0.0
        }
    });
    Some(c.into_image())
}

/// İşaretli uzaklıktan (içerisi eksi) kenarı yumuşatılmış örtme oranı.
fn cover(distance: f32) -> f32 {
    (0.5 - distance).clamp(0.0, 1.0)
}

fn rounded_rect(x: f32, y: f32, half: (f32, f32), r: f32) -> f32 {
    let (qx, qy) = (x.abs() - half.0 + r, y.abs() - half.1 + r);
    qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0) - r
}

fn mix(a: f32, b: f32, t: f32) -> f32 {
    a + (b - a) * t
}

/// Işığın `y` satırındaki gücü (0–1): önü keskin, kuyruğu uzun. Dalga dönemlidir;
/// biri uçlardan çıkarken yenisi alttan girer, döngü sıçramaz.
fn glow(y: f32, phase: f32) -> f32 {
    const PERIOD: f32 = 1.35;
    let head = 1.08 - PERIOD * phase;
    [-PERIOD, 0.0, PERIOD]
        .into_iter()
        .map(|shift| {
            let e = y - head + shift;
            let width = if e < 0.0 { 0.05 } else { 0.2 };
            (-(e / width).powi(2)).exp()
        })
        .fold(0.0, f32::max)
}

/// Okların örtme haritasını halka ışığı için yayar (dört geçişli kutu süzgeci).
fn blur(mask: &[f32], w: usize, h: usize) -> Vec<f32> {
    let mut cur = mask.to_vec();
    for pass in 0..4 {
        let src = cur.clone();
        for y in 0..h {
            for x in 0..w {
                let at = |d: isize| {
                    let (nx, ny) = if pass % 2 == 0 {
                        (x as isize + d, y as isize)
                    } else {
                        (x as isize, y as isize + d)
                    };
                    if nx < 0 || ny < 0 || nx >= w as isize || ny >= h as isize {
                        0.0
                    } else {
                        src[ny as usize * w + nx as usize]
                    }
                };
                cur[y * w + x] = (at(-1) + at(0) + at(1)) / 3.0;
            }
        }
    }
    cur
}

struct Canvas {
    px: Vec<u8>,
    w: usize,
    h: usize,
}

impl Canvas {
    /// Simgeyi (varsa ışığıyla) tuvale koyar. macOS'ta tuval sağda `pill`
    /// genişliğinde bir rozete yer açacak kadar geniştir.
    fn new(base: &Image, recolor: bool, pill: f32, phase: Option<f32>) -> Self {
        let (bw, h) = (base.width() as usize, base.height() as usize);
        let w = if recolor {
            ((PILL_X + pill) * h as f32 / 44.0).ceil() as usize
        } else {
            bw
        };
        let src = base.rgba().as_chunks::<4>().0;
        // Okların maskesi: macOS'ta saydamlık, Windows'ta zeminden açık olan yer.
        let mask: Vec<f32> = src
            .iter()
            .map(|p| {
                let a = p[3] as f32 / 255.0;
                if recolor {
                    a
                } else {
                    a * ((p[0] as f32 - 90.0) / 150.0).clamp(0.0, 1.0)
                }
            })
            .collect();
        let halo = blur(&mask, bw, h);
        let mut px = vec![0u8; w * h * 4];
        for y in 0..h {
            let g = phase.map_or(0.0, |p| glow(y as f32 / h as f32, p));
            for x in 0..bw.min(w) {
                let (s, t, b) = (src[y * bw + x], mask[y * bw + x], halo[y * bw + x]);
                let i = (y * w + x) * 4;
                if recolor {
                    let around = b * g * 0.85 * (1.0 - t);
                    let alpha = t + around;
                    if alpha <= 0.0 {
                        continue;
                    }
                    for c in 0..3 {
                        let (blue, light) = (BLUE[c] as f32, LIGHT[c] as f32);
                        let arrow = mix(blue, light, g * 0.95);
                        let air = mix(blue, light, 0.6);
                        px[i + c] = ((arrow * t + air * around) / alpha).round() as u8;
                    }
                    px[i + 3] = (alpha * 255.0).round() as u8;
                } else {
                    for c in 0..3 {
                        let mut v = s[c] as f32;
                        if phase.is_some() {
                            let light = LIGHT[c] as f32;
                            v = mix(v, mix(WIN_ARROWS[c] as f32, light, g), t);
                            v = mix(v, light, b * g * 0.35 * (1.0 - t));
                        }
                        px[i + c] = v.round() as u8;
                    }
                    px[i + 3] = s[3];
                }
            }
        }
        Self { px, w, h }
    }

    /// Windows'ta rozetin yeri: sağ alt köşe (merkez x, y, yarıçap).
    fn corner_disc(&self) -> (f32, f32, f32) {
        let r = self.w as f32 * 0.33;
        (self.w as f32 - r - 0.5, self.h as f32 - r - 0.5, r)
    }

    fn each(&mut self, mut f: impl FnMut(f32, f32, &mut [u8; 4])) {
        for (i, p) in self.px.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            f((i % self.w) as f32 + 0.5, (i / self.w) as f32 + 0.5, p);
        }
    }

    /// Şeklin içini saydam yapar (rozetin çevresindeki boşluk).
    fn cut(&mut self, shape: impl Fn(f32, f32) -> f32) {
        self.each(|x, y, p| p[3] = (p[3] as f32 * (1.0 - cover(shape(x, y)))) as u8);
    }

    fn fill(&mut self, color: Rgb, shape: impl Fn(f32, f32) -> f32) {
        self.blend(color, |x, y| cover(shape(x, y)));
    }

    /// Rengi verilen örtme oranıyla üste koyar.
    fn blend(&mut self, color: Rgb, amount: impl Fn(f32, f32) -> f32) {
        self.each(|x, y, p| {
            let a = amount(x, y);
            if a <= 0.0 {
                return;
            }
            let under = p[3] as f32 / 255.0 * (1.0 - a);
            let alpha = a + under;
            for c in 0..3 {
                p[c] = ((color[c] as f32 * a + p[c] as f32 * under) / alpha).round() as u8;
            }
            p[3] = (alpha * 255.0).round() as u8;
        });
    }

    /// Rakamı (10: "+") merkezi verilen noktada, `scale` ölçeğiyle çizer.
    fn glyph(&mut self, index: usize, cx: f32, cy: f32, scale: f32) {
        let lines = strokes(index);
        self.fill(INK, |x, y| {
            let p = ((x - cx) / scale + 5.0, (y - cy) / scale + 8.5);
            let d = lines
                .iter()
                .flat_map(|l| l.windows(2))
                .map(|s| segment_distance(p, s[0], s[1]))
                .fold(f32::MAX, f32::min);
            (d - STROKE / 2.0) * scale
        });
    }

    fn into_image(self) -> Image<'static> {
        Image::new_owned(self.px, self.w as u32, self.h as u32)
    }
}

type Point = (f32, f32);

const STROKE: f32 = 4.6;

fn segment_distance(p: Point, a: Point, b: Point) -> f32 {
    let (dx, dy) = (b.0 - a.0, b.1 - a.1);
    let len = (dx * dx + dy * dy).max(f32::EPSILON);
    let t = (((p.0 - a.0) * dx + (p.1 - a.1) * dy) / len).clamp(0.0, 1.0);
    (p.0 - a.0 - t * dx).hypot(p.1 - a.1 - t * dy)
}

/// Elips yayı; açılar derece, y aşağı doğru (0 sağ, 90 alt, 270 üst).
fn arc(c: Point, r: Point, from: f32, to: f32) -> Vec<Point> {
    (0..=20)
        .map(|i| {
            let a = mix(from, to, i as f32 / 20.0).to_radians();
            (c.0 + r.0 * a.cos(), c.1 + r.1 * a.sin())
        })
        .collect()
}

/// Rakamların çizgileri, 10x17'lik kutuda; 10 ve üstü "+".
fn strokes(index: usize) -> Vec<Vec<Point>> {
    match index {
        0 => vec![arc((5.0, 8.5), (5.0, 8.5), 0.0, 360.0)],
        1 => vec![vec![(1.5, 3.5), (6.0, 0.0), (6.0, 17.0)]],
        2 => {
            let mut l = arc((5.0, 5.0), (5.0, 5.0), 190.0, 400.0);
            l.extend([(0.0, 17.0), (10.0, 17.0)]);
            vec![l]
        }
        3 => vec![
            arc((5.0, 4.3), (4.5, 4.3), 205.0, 450.0),
            arc((5.0, 12.8), (5.0, 4.2), 270.0, 515.0),
        ],
        4 => vec![vec![(7.5, 17.0), (7.5, 0.0), (-0.5, 12.0), (10.5, 12.0)]],
        5 => {
            let mut l = vec![(9.0, 0.0), (1.2, 0.0)];
            l.extend(arc((4.7, 11.6), (5.3, 5.4), 222.0, 505.0));
            vec![l]
        }
        6 => vec![
            arc((5.0, 11.8), (5.0, 5.2), 0.0, 360.0),
            arc((9.0, 11.8), (9.0, 11.8), 180.0, 265.0),
        ],
        7 => vec![vec![(0.0, 0.0), (10.0, 0.0), (3.5, 17.0)]],
        8 => vec![
            arc((5.0, 4.2), (4.3, 4.2), 0.0, 360.0),
            arc((5.0, 12.7), (5.0, 4.3), 0.0, 360.0),
        ],
        // 6'nın yarım tur dönmüşü.
        9 => strokes(6)
            .into_iter()
            .map(|l| l.into_iter().map(|(x, y)| (10.0 - x, 17.0 - y)).collect())
            .collect(),
        _ => vec![vec![(0.5, 8.5), (9.5, 8.5)], vec![(5.0, 4.0), (5.0, 13.0)]],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC_PNG: &[u8] = include_bytes!("../icons/tray-on.png");
    const WIN_PNG: &[u8] = include_bytes!("../icons/tray-win-on.png");

    fn pixel(img: &Image, x: u32, y: u32) -> [u8; 4] {
        let i = ((y * img.width() + x) * 4) as usize;
        img.rgba()[i..i + 4].try_into().unwrap()
    }

    #[test]
    fn badge_is_green_or_orange() {
        for (png, mac, x, y) in [(MAC_PNG, true, 46, 22), (WIN_PNG, false, 12, 21)] {
            let ok = connected(png, 2, false, 0, mac).unwrap();
            let warn = connected(png, 2, true, 0, mac).unwrap();
            assert_eq!(pixel(&ok, x, y), [GREEN[0], GREEN[1], GREEN[2], 255]);
            assert_eq!(pixel(&warn, x, y), [ORANGE[0], ORANGE[1], ORANGE[2], 255]);
        }
    }

    #[test]
    fn mac_badge_does_not_cover_the_arrows() {
        let base = Image::from_bytes(MAC_PNG).unwrap();
        let img = connected(MAC_PNG, 2, false, 0, true).unwrap();
        assert!(img.width() > base.width());
        assert_eq!(img.height(), base.height());
        for y in 0..base.height() {
            for x in 0..base.width() {
                assert!(pixel(&img, x, y)[3] >= pixel(&base, x, y)[3], "{x},{y}");
            }
        }
    }

    #[test]
    fn windows_icon_stays_square() {
        let img = connected(WIN_PNG, 12, false, 3, false).unwrap();
        assert_eq!((img.width(), img.height()), (32, 32));
    }

    #[test]
    fn light_rises_and_loops() {
        let brightest = |phase: f32| {
            (0..100)
                .max_by(|a, b| {
                    let g = |y: i32| glow(y as f32 / 100.0, phase);
                    g(*a).total_cmp(&g(*b))
                })
                .unwrap()
        };
        assert!(brightest(0.2) > brightest(0.4));
        assert!(brightest(0.4) > brightest(0.6));
        for y in 0..=20 {
            let y = y as f32 / 20.0;
            assert!((glow(y, 0.0) - glow(y, 1.0)).abs() < 0.01);
        }
        for (png, mac) in [(MAC_PNG, true), (WIN_PNG, false)] {
            let frame = |f| connected(png, 1, false, f, mac).unwrap().rgba().to_vec();
            assert_ne!(frame(0), frame(8));
            assert_eq!(frame(0), frame(FLOW_FRAMES));
        }
    }

    #[test]
    fn spinner_frames_rotate_and_loop() {
        for (png, mac) in [(MAC_PNG, true), (WIN_PNG, false)] {
            let frame = |f| spinner(png, f, mac).unwrap().rgba().to_vec();
            assert_ne!(frame(0), frame(3));
            assert_eq!(frame(0), frame(SPIN_FRAMES));
        }
    }

    #[test]
    fn different_counts_draw_different_digits() {
        let draw = |n| {
            connected(MAC_PNG, n, false, 0, true)
                .unwrap()
                .rgba()
                .to_vec()
        };
        for a in 1..=10 {
            for b in a + 1..=10 {
                assert_ne!(draw(a), draw(b), "{a} {b}");
            }
        }
        assert_eq!(draw(42), draw(10));
    }
}
