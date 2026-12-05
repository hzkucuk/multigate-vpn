<p align="center">
  <img src="src-tauri/icons/128x128@2x.png" width="128" alt="MultiGate VPN simgesi">
</p>

<h1 align="center">MultiGate VPN</h1>

<p align="center">
  <b>Birden çok VPN ağ geçidine aynı anda, menü çubuğundan bağlanın.</b><br>
  Açık kaynak · Rust ile yazıldı · Tauri ile geliştirildi · MIT lisanslı
</p>

<p align="center">
  <a href="README.md">English</a> ·
  <a href="docs/ARCHITECTURE.md">Mimari</a> ·
  <a href="docs/SECURITY.md">Güvenlik</a> ·
  <a href="docs/ROADMAP.md">Yol haritası</a>
</p>

---

## Neden?

Her biri kendi FortiGate'inin arkasında duran birkaç firmaya destek veriyorsanız, resmî istemci **aynı anda tek tünel** açmanıza izin verir. İkinci müşterinin ağında iş yapmak için önce birinciden çıkmanız, geri dönerken yeniden bağlanmanız gerekir.

MultiGate VPN bu sınırı kaldırır. Her profil kendi tünelini ve kendi ağ arayüzünü alır. Bir müşteriye uzak masaüstüyle bağlıyken diğerindeki SSH oturumunuz açık kalır. Bağlanmak için menü çubuğunda müşterinin adına tıklarsınız, kesmek için bir daha tıklarsınız.

## Özellikler

- **Aynı anda birden çok tünel.** Her bağlantı kendi sürecinde ve kendi `ppp` arayüzünde çalışır.
- **Menü çubuğu öncelikli.** Bağlanmak ve kesmek menü çubuğundan yapılır. Hangi tünellerin açık olduğunu tik işaretleri, kaç tane açık olduğunu simge gösterir.
- **Ağ çakışması uyarısı.** Uygulama yönlendirme tablosunu okur ve şu durumlarda uyarır:
  - iki tünel aynı alt ağa yönlendiriyorsa (örneğin iki müşteri de `192.168.1.0/24` kullanıyorsa),
  - bir tünel yerel ağınızla çakışıyorsa,
  - bir ağ geçidi bütün trafiği kendi üzerinden geçiriyorsa (full tunnel).
- **FortiClient'tan profil aktarma.** İlk açılışta mevcut SSL VPN profillerinizi (ad, sunucu, port, kullanıcı) içeri alır.
- **Parolalar macOS Anahtar Zinciri'nde durur.** Profil dosyasına asla yazılmaz.
- **İlk kullanımda sertifika onayı.** Tanınmayan bir sunucu sertifikasının SHA-256 özeti gösterilir, tek tıkla güvenirsiniz.
- **FortiToken / tek kullanımlık kod desteği.** Profil başına açılır, bağlanmadan önce kod sorulur.
- **Her profil için canlı günlük ve tünel bilgisi:** tünel IP'si, arayüz, süre ve yönlendirilen ağlar.
- **Yeniden başlatmaya dayanıklı.** Uygulama kapanırken açık kalan tüneller, bir sonraki açılışta yeniden bulunur.

## Nasıl çalışır?

MultiGate VPN **Rust** ile, **[Tauri 2](https://tauri.app)** üzerinde yazıldı. Tünelleri **Fortinet FortiGate SSL VPN protokolünü** konuşan, olgun ve açık kaynaklı **[openfortivpn](https://github.com/adrienverge/openfortivpn)** kurar. MultiGate VPN her profil için ayrı bir openfortivpn süreci başlatır, onları izler ve durumlarını yerel bir menüde gösterir.

```
 menü çubuğu / pencere (Tauri, HTML)
            │
   multigate-vpn (Rust)  ── Anahtar Zinciri, profiller, yönlendirme analizi
            │ sudo (tek kural, tek dosya)
   multigate-helper (Rust, root)  ── her parametreyi denetler
            │
   openfortivpn ×N  ──  ppp0, ppp1, …  ──  FortiGate A, B, …
```

Ayrıntılar [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) dosyasında.

## Platform ve protokol desteği

| Platform | Durum |
|---|---|
| macOS 12+ (Apple Silicon, Intel) | ✅ Çalışıyor |
| Windows | 🛠 Planlandı. Rust/Tauri uygulaması doğrudan taşınabiliyor. openfortivpn ise Windows'ta çalışmadığı için yerel bir tünel motoru gerekiyor ([yol haritası](docs/ROADMAP.md)). |
| Linux | 🛠 Planlandı. openfortivpn orada zaten çalışıyor, iş büyük ölçüde paketlemeden ibaret. |

| VPN protokolü | Durum |
|---|---|
| Fortinet FortiGate **SSL VPN** | ✅ openfortivpn ile |
| Fortinet **IPsec** | 🛠 Planlandı |
| Cisco AnyConnect, Palo Alto GlobalProtect, Ivanti (Pulse) | 🛠 OpenConnect ile planlandı |
| OpenVPN | 🛠 Planlandı |
| WireGuard | 🛠 Planlandı |

## Kurulum (kaynaktan)

Gerekenler: macOS 12+, [Homebrew](https://brew.sh), [Rust](https://rustup.rs) ve Tauri CLI.

```bash
brew install openfortivpn
cargo install tauri-cli --version "^2"

git clone https://github.com/hzkucuk/multigate-vpn.git
cd multigate-vpn
cargo build --release -p multigate-helper   # root yardımcısı uygulamanın içine paketlenir
cd src-tauri && cargo tauri build
open ../target/release/bundle/macos/"MultiGate VPN.app"
```

Kalıcı kullanmak isterseniz uygulamayı `/Applications` klasörüne taşıyın.

## İlk kullanım

1. Menü çubuğundaki kalkan simgesine tıklayın ve **Profilleri yönet…**'i seçin.
2. **Yardımcıyı kur**'a basın. macOS yönetici parolanızı **bir kez** sorar. Bu adım küçük bir root yardımcısı ve tek bir `sudoers` kuralı kurar. [Tam olarak ne yaptığı burada.](docs/SECURITY.md)
3. Her profilin parolasını girip **Kaydet**'e basın.
4. Bağlanın. Bir ağ geçidine ilk bağlanışta sertifika özeti gösterilir. Kontrol edip güvenin.

## Bilinmesi gerekenler

- **Split tunnel isteyin.** İki tünelin aynı anda çalışabilmesi için ağ geçitlerinden hiçbiri varsayılan yolu (default route) dağıtmamalı. MultiGate VPN bu durumda uyarır.
- **Çakışan müşteri ağlarına** iki tünelden aynı anda ulaşılamaz. Uygulama hangi alt ağların çakıştığını gösterir; o adreslere giden trafiği tünellerden yalnızca biri taşıyabilir.
- **FortiOS 7.6.3 ve sonrası** SSL VPN tünel modunu bırakıp IPsec'e geçiyor. Bu sürümlerdeki ağ geçitleri için planlanan IPsec desteği gerekecek.
- SAML / SSO ile giriş henüz desteklenmiyor.

## Katkı

Hata bildirimlerine ve pull request'lere açığız. Bkz. [CONTRIBUTING.md](CONTRIBUTING.md).

## Lisans

[MIT](LICENSE). openfortivpn, GPLv3 lisanslı ayrı bir programdır. Kullanıcı tarafından kurulur, uygulamayla birlikte dağıtılmaz. MultiGate VPN onu yalnızca harici bir süreç olarak çalıştırır.

## Sorumluluk reddi

MultiGate VPN bağımsız bir açık kaynak projesidir. **Fortinet, Inc. ile bir bağlantısı yoktur, Fortinet tarafından onaylanmamış ve desteklenmemektedir.** Fortinet, FortiGate, FortiClient ve FortiToken, Fortinet, Inc.'in ticari markalarıdır ve burada yalnızca uyumluluğu belirtmek için anılmıştır.
