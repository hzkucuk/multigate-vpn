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
  <a href="docs/FORTIGATE.md">FortiGate kurulumu</a> ·
  <a href="docs/ROADMAP.md">Yol haritası</a>
</p>

---

## Neden?

Her biri kendi FortiGate'inin arkasında duran birkaç firmaya destek veriyorsanız, resmî istemci **aynı anda tek tünel** açmanıza izin verir. İkinci müşterinin ağında iş yapmak için önce birinciden çıkmanız, geri dönerken yeniden bağlanmanız gerekir.

MultiGate VPN bu sınırı kaldırır. Her profil kendi tünelini ve kendi ağ arayüzünü alır. Bir müşteriye uzak masaüstüyle bağlıyken diğerindeki SSH oturumunuz açık kalır. Bağlanmak için menü çubuğunda müşterinin adına tıklarsınız, kesmek için bir daha tıklarsınız.

## Özellikler

- **Aynı anda birden çok tünel, farklı protokoller.** Fortinet SSL VPN, Fortinet IPsec, OpenConnect (Cisco AnyConnect, Palo Alto GlobalProtect, Ivanti/Pulse, F5, Array) ve WireGuard profilleri yan yana açık durabilir. Her biri kendi arayüzünde çalışır.
- **Menü çubuğu öncelikli.** Bağlanmak ve kesmek menü çubuğundan yapılır. Hangi tünellerin açık olduğunu tik işaretleri, kaç tane açık olduğunu simge gösterir.
- **Ağ çakışması uyarısı.** Uygulama yönlendirme tablosunu okur ve şu durumlarda uyarır:
  - iki tünel aynı alt ağa yönlendiriyorsa (örneğin iki müşteri de `192.168.1.0/24` kullanıyorsa),
  - bir tünel yerel ağınızla çakışıyorsa,
  - bir ağ geçidi bütün trafiği kendi üzerinden geçiriyorsa (full tunnel).
- **FortiClient'tan profil aktarma.** İlk açılışta mevcut SSL VPN profillerinizi (ad, sunucu, port, kullanıcı) ve ön paylaşımlı anahtar kullanan IPsec profillerinizi (ad, sunucu, kullanıcı, IKE sürümü, DH grubu, PFS, mod, yerel kimlik) içeri alır. FortiClient ön paylaşımlı anahtarı şifreli sakladığı için onu bir kez kendiniz girersiniz.
- **strongSwan ile Fortinet IPsec.** IKEv1 agresif mod (isteğe bağlı ana mod), ön paylaşımlı anahtar ve XAuth, mode-config ile sanal IP ve ağ geçidinin gönderdiği split-tunnel ağları. Seçenek olarak IKEv2 de var: ön paylaşımlı anahtar ve EAP ile, yalnızca ön paylaşımlı anahtarla (0.3.1) ya da ağ geçidi sertifikası ve EAP ile (0.4.0). Sonuncusunda ağ geçidi kendini alan adına verilmiş bir Let's Encrypt sertifikasıyla kanıtlar, kullanıcı adı ve parolayla girilir, ön paylaşımlı anahtar yoktur. DH grubu (2, 5, 14, 15, 16, 19, 20, 21), PFS, yerel kimlik ve gerekirse tünelden geçecek ağlar ayarlanabilir. 0.3'te yeni. IKEv1 XAuth, IKEv2 yalnız PSK ve IKEv2 sertifika + EAP gerçek FortiGate'lerde denendi; IKEv2 PSK + EAP henüz denenmedi.
- **FortiGate kurulum rehberi.** Profil penceresinin kenar çubuğunda **FortiGate kurulum rehberi**'ne tıklayın. Dört dial-up IPsec şablonundan birini seçin (IKEv2 sertifika + EAP, IKEv2 yalnız PSK, IKEv2 PSK + EAP, IKEv1 PSK + XAuth) ve kendi değerlerinizi girin. Sayfa FortiGate CLI komutlarını ve istemcide seçilecek profil ayarlarını üretir, her şablonun hangi platformlarda denendiğini gösterir. Komutlar yerelde üretilir, hiçbir yere gönderilmez. Bkz. [docs/FORTIGATE.md](docs/FORTIGATE.md) (İngilizce).
- **Gizli bilgiler macOS Anahtar Zinciri'nde durur.** Parolalar ve IPsec ön paylaşımlı anahtarları profil dosyasına asla yazılmaz.
- **İlk kullanımda sertifika onayı** (SSL VPN ve OpenConnect). Tanınmayan bir sunucu sertifikasının SHA-256 özeti gösterilir, tek tıkla güvenirsiniz.
- **FortiToken / tek kullanımlık kod desteği** (SSL VPN ve OpenConnect profilleri). Profil başına açılır, bağlanmadan önce kod sorulur. IPsec profillerinde henüz yok.
- **WireGuard yapılandırmaları güvende.** Yapılandırmayı yapıştırın ya da `.conf` dosyasını açın. Anahtar Zinciri'nde saklanır. Root olarak kabuk komutu çalıştıracak `PreUp`/`PostUp` türü satırlar reddedilir.
- **Her profil için canlı günlük ve tünel bilgisi:** tünel IP'si, arayüz, süre ve yönlendirilen ağlar. Günlük ayrıca `~/Library/Logs/MultiGate VPN/<profil>.log` dosyasına, rota analizi sonuçları ve uyarılarla birlikte yazılır (yaklaşık 1 MiB, artı bir eski dosya).
- **Sahipsiz tünel kalmaz.** Uygulama nasıl kapanırsa kapansın (Çık, çökme, zorla çıkma, oturumu kapatma), tünelleri de onunla birlikte iner.
- **GitHub Releases üzerinden otomatik güncelleme** (0.5.1'de yeni). Uygulama açıldıktan 20 saniye sonra, ardından 6 saatte bir yeni sürüm olup olmadığına bakar. Yeni sürüm bulunursa menüde ve pencerede gösterilir; **Yükle ve yeniden başlat**'a tıklamadan hiçbir şey kurulmaz. Kurulum uygulamayı yeniden başlattığı için açık tüneller önce kapatılır. Her güncelleme imzalıdır ve imzası uygulamaya gömülü açık anahtarla eşleşmezse kurulmaz.

## Nasıl çalışır?

MultiGate VPN **Rust** ile, **[Tauri 2](https://tauri.app)** üzerinde yazıldı. VPN protokollerini kendisi uygulamaz. Kendini kanıtlamış açık kaynak motorları her profil için ayrı ayrı çalıştırır ve durumlarını yerel bir menüde gösterir:

- **Fortinet FortiGate SSL VPN protokolü** için **[openfortivpn](https://github.com/adrienverge/openfortivpn)**
- **Fortinet FortiGate IPsec** (dial-up, IKEv1 XAuth, IKEv2 PSK + EAP, IKEv2 sertifika + EAP ya da IKEv2 yalnız PSK) için **[strongSwan](https://www.strongswan.org/)** (`charon`)
- Cisco AnyConnect, Palo Alto GlobalProtect, Ivanti (Pulse) Connect Secure, Juniper, F5 ve Array için **[OpenConnect](https://www.infradead.org/openconnect/)**
- **[WireGuard](https://www.wireguard.com/)** (`wg-quick` ve `wireguard-go`)

```
 menü çubuğu / pencere (Tauri, HTML)
            │
   multigate-vpn (Rust)  ── Anahtar Zinciri, profiller, yönlendirme analizi
            │ sudo (tek kural, tek dosya)
   multigate-helper (Rust, root)  ── her parametreyi denetler
            │
   openfortivpn / openconnect / wg-quick / charon  ──  ppp0, utun4, utun5 …  ──  ağ geçidi A, B, C …
```

Bütün IPsec profilleri tek bir `charon` sürecini paylaşır, çünkü UDP 500 ve 4500'ü yalnızca bir süreç dinleyebilir. Yardımcı onu ilk IPsec bağlantısında başlatır, son bağlantı kapanınca durdurur.

Bu, macOS'taki yapı. Hâlâ geliştirilen Windows sürümü bunun yerine Windows'un yerleşik IKEv2 istemcisini kullanır ve root yardımcısına ihtiyaç duymaz ([aşağıda](#windows-geliştiriliyor)).

Ayrıntılar [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) dosyasında.

## Platform ve protokol desteği

| Platform | Durum |
|---|---|
| macOS 12+ (Apple Silicon, Intel) | ✅ Var |
| Linux | 🛠 Planlandı, Windows'tan sonra. openfortivpn, strongSwan, OpenConnect ve WireGuard orada zaten çalışıyor, iş büyük ölçüde paketlemeden ibaret. |
| Windows | 🛠 Geliştiriliyor, ilk sürüm yakında. Yalnızca Fortinet **IPsec** IKEv2 (sertifika + EAP), Windows'un yerleşik IKEv2 istemcisiyle. Henüz yayımlanmadı: yükleyici yok, imzasız. Bkz. [Windows (geliştiriliyor)](#windows-geliştiriliyor). Windows'ta Fortinet SSL VPN planlanmıyor ([yol haritası](docs/ROADMAP.md)). |
| Android | Değerlendiriliyor. Henüz çalışma başlamadı. |

Bütün platformlar tek bir sürüm numarasını paylaşacak.

| VPN protokolü | Durum |
|---|---|
| Fortinet FortiGate **SSL VPN** | ✅ openfortivpn ile, gerçek ağ geçitlerinde denendi |
| Fortinet FortiGate **IPsec** (IKEv1 XAuth, IKEv2 PSK + EAP, IKEv2 sertifika + EAP, IKEv2 yalnız PSK) | ✅ strongSwan ile, 0.3'te yeni. IKEv1 XAuth, IKEv2 yalnız PSK ve IKEv2 sertifika + EAP (0.4'te yeni) gerçek FortiGate'lerde denendi; 🧪 IKEv2 PSK + EAP henüz denenmedi, deneyimlerinizi bekliyoruz. |
| Cisco AnyConnect, Palo Alto GlobalProtect, Ivanti (Pulse), Juniper, F5, Array | 🧪 OpenConnect ile. 0.2'de yeni, henüz gerçek sunucularda denenmedi; deneyimlerinizi bekliyoruz. |
| WireGuard | 🧪 wg-quick ile. 0.2'de yeni, henüz gerçek sunucularda denenmedi; deneyimlerinizi bekliyoruz. |
| OpenVPN | 🛠 Planlandı |

✅ gerçek ağ geçitlerinde denendi · 🧪 kodlandı, henüz gerçek ağ geçitlerinde denenmedi · 🛠 planlandı

## Kurulum (kaynaktan)

Gerekenler: macOS 12+, [Homebrew](https://brew.sh), [Rust](https://rustup.rs) ve Tauri CLI.

```bash
brew install openfortivpn                    # Fortinet SSL VPN
brew install openconnect wireguard-tools     # isteğe bağlı: OpenConnect ve WireGuard profilleri
brew install strongswan                      # isteğe bağlı: Fortinet IPsec profilleri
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
3. Her profilin parolasını girip **Kaydet**'e basın. IPsec profilleri ön paylaşımlı anahtarı da ister; "sertifika + EAP" profillerinde ön paylaşımlı anahtar yoktur.
4. Bağlanın. Bir ağ geçidine ilk SSL VPN ya da OpenConnect bağlantısında sertifika özeti gösterilir. Kontrol edip güvenin.

## Bilinmesi gerekenler

- **Split tunnel isteyin.** İki tünelin aynı anda çalışabilmesi için ağ geçitlerinden hiçbiri varsayılan yolu (default route) dağıtmamalı. MultiGate VPN bu durumda uyarır.
- **Çakışan müşteri ağlarına** iki tünelden aynı anda ulaşılamaz. Uygulama hangi alt ağların çakıştığını gösterir; o adreslere giden trafiği tünellerden yalnızca biri taşıyabilir.
- **FortiOS 7.6.3 ve sonrası** SSL VPN tünel modunu bırakıp IPsec'e geçiyor. Bu sürümlerdeki ağ geçitleri için **Fortinet IPsec** profili kullanın. IPsec desteği 0.3'te yeni. IKEv1 XAuth, IKEv2 yalnız PSK ve IKEv2 sertifika + EAP gerçek FortiGate'lerde denendi; IKEv2 PSK + EAP henüz denenmedi. Neyin çalışıp neyin çalışmadığını bildirirseniz seviniriz.
- **0.4'te IPsec sınırları:**
  - FortiToken / tek kullanımlık kod henüz yok,
  - istemci sertifikası yok. İstemci ön paylaşımlı anahtar ve XAuth (IKEv1) ya da EAP-MSCHAPv2 (IKEv2) ile, yalnızca ön paylaşımlı anahtarla (IKEv2, "yalnız PSK") ya da kendini sertifikayla kanıtlayan bir ağ geçidine EAP-MSCHAPv2 ile (IKEv2, "sertifika + EAP", 0.4'te yeni) girer. Yalnız PSK'da anahtarı bilen herkes bağlanabilir, kişiye özel giriş yoktur; yalnızca ağ geçidi böyle kurulmuşsa kullanın,
  - "sertifika + EAP" yalnızca Let's Encrypt sertifikası kabul eder: sertifika, yardımcının içine gömülü ISRG Root X1 ya da X2'ye zincirlenmeli (sistem anahtar zinciri ve başka sertifika makamları kullanılmaz) ve konusu birebir `CN=<sunucu adı>` olmalı (`CN=*.example.com` gibi joker ad eşleşmez). Ağ geçidi IKE kimliği olarak da bu konuyu (DN) göndermeli; FortiGate yerel kimliği (`localid`) boş bırakıldığında (varsayılan) böyle yapar. FortiGate kimlik olarak alan adı gönderiyorsa (`localid` ayarlıysa) bağlantı kurulmaz. Profildeki sunucu IP değil, bu alan adı olmalı; kullanıcı adı ya da yerel kimlik sunucu adıyla aynı olamaz. İptal (CRL/OCSP) denetimi yapılmaz,
  - FortiClient'ın kendi IPsec bağlantısı aynı anda açıksa ikisi de UDP 500 ve 4500'ü ister ve bağlantı kurulamaz. Önce FortiClient'taki bağlantıyı kesin,
  - ağ geçidinin gönderdiği DNS sunucuları uygulanmaz (diğer motorlarda olduğu gibi),
  - ağ geçidine yalnızca IPv4 üzerinden bağlanılır,
  - ön paylaşımlı anahtarla ağ geçidi kendini bağlandığınız adresle tanıtmalı. NAT arkasındaki ya da kendi yerel kimliği ayarlı bir FortiGate henüz desteklenmiyor. "Sertifika + EAP"ta ağ geçidi kendini bunun yerine sertifikasının konusuyla (`CN=<sunucu adı>`) tanıtır,
  - bir ağ geçidine aynı anda tek IPsec bağlantısı açılabilir. Ayrıca sunucu adı bu profilin kullanıcı adına ya da yerel kimliğine eşit olan başka bir IPsec profili açıkken (ya da tersi) profil bağlanmaz,
  - IKEv2'de FortiGate split ağlarını strongSwan'ın okumadığı bir biçimde gönderir. Ağ geçidinde phase 2'nin yerel seçicisi bu ağlara ayarlanmazsa (`phase2-interface` içinde `set src-subnet …`) ya da ağlar profilde **Tünelden geçecek ağlar** alanına yazılmazsa tünel tam tünel olur (IKEv1'de bu alana yalnızca bir ağ yazılabilir).
- SAML / SSO ile giriş henüz desteklenmiyor. Parola ve tek bir koddan fazlasını isteyen OpenConnect girişleri de desteklenmiyor.
- `wg-quick`, WireGuard yapılandırmasındaki `DNS =` satırını bütün ağ servislerine uygular. Başka tüneller de açık olacaksa bu satırı kaldırın.
- **Otomatik güncelleme henüz baştan sona denenmedi.** Güncelleyiciyi içeren ilk sürüm 0.5.1; ilk gerçek güncelleme 0.5.2'ye geçişte olacak. O zamana kadar güncelleme bildirimi çalışmazsa yeni sürümü Releases sayfasından indirin.

## Windows (geliştiriliyor)

Windows sürümü henüz yayımlanmadı. Yayımlanmış bir yükleyici yok, derlemeler imzasız. Kod bugün şunları yapıyor:

- **Tek profil türü.** Yalnızca **IKEv2 sertifika + EAP** (EAP-MSCHAPv2) kullanan Fortinet IPsec profilleri bağlanır. Bu, [FortiGate kurulum rehberi](docs/FORTIGATE.md)'ndeki ilk şablondur. Windows'ta Fortinet SSL VPN planlanmıyor. OpenConnect, WireGuard, IKEv1 ve IKEv2 "yalnız PSK" Windows'ta henüz yok; ileride gelebilir.
- **Windows'un kendi IKEv2 istemcisi.** Tüneli strongSwan değil, Windows'a yerleşik IKEv2 istemcisi (RAS API) kurar. Yönetici yetkisi, root yardımcısı ya da sudoers kuralı yoktur.
- **Her tünel için bir süreç.** Uygulama her tünel için kendi `.exe`'sini `--ras-tunnel` kipinde başlatır. Bu süreç stdin'i kapanınca bağlantıyı keser; macOS'taki gibi tüneller uygulamadan uzun yaşamaz. Aynı profil iki kez bağlanamaz.
- **Sabit şifreleme:** AES-GCM 128, SHA-256, DH grubu 14, PFS grubu 14. Profildeki DH grubu ve PFS ayarları kullanılmaz. FortiGate şablonu bu değerleri kabul eder.
- **Split tünel ağ geçidinden gelir.** Ağ geçidinin gönderdiği traffic selector'lar rota olur. Profildeki **Tünelden geçecek ağlar** listesi Windows'ta kullanılmaz; bu yüzden ağ geçidinde phase 2 `src-subnet` ayarlı olmalı (şablon bunu yapar).
- **VPN girdileri.** Her profil, kendi telefon defterinizde (`%APPDATA%\Microsoft\Network\Connections\Pbk\rasphone.pbk`) `MultiGate-<profil kimliği>` adlı bir girdi alır. Bu girdi Windows'un VPN ayarlarında görünür. Profil uygulamada silinince girdi de silinir.
- **Parola** Windows Kimlik Bilgisi Yöneticisi'nde saklanır ve tünel sürecine stdin'den verilir, asla argüman olarak verilmez.
- **Kopmalar** Windows'un RAS kopma bildirimiyle algılanır; yedek olarak durum 3 saniyede bir yoklanır. Yanlış parola (RAS hatası 645) otomatik yeniden denemeyi durdurur.

**Denendi:** Windows 11 ARM sanal makinede, iki gerçek FortiGate'e (iki farklı ağ geçidi) aynı anda bağlanıldı. Split rotalar doğruydu, trafik geçti.

**Henüz yapılmadı ya da denenmedi:**

- uygulamanın Windows arayüzü (pencere ve bildirim alanı simgesi) elle denenmedi,
- Windows'ta rota çakışma analizi yok,
- FortiClient'tan profil aktarma yalnızca macOS'ta,
- yükleyici (NSIS) yayımlanmadı, derlemeler imzasız.

## Katkı

Hata bildirimlerine ve pull request'lere açığız. Bkz. [CONTRIBUTING.md](CONTRIBUTING.md).

## Lisans

[MIT](LICENSE). openfortivpn (GPLv3) ve strongSwan (GPLv2 ya da sonrası) ayrı programlardır. Kullanıcı tarafından kurulur, uygulamayla birlikte dağıtılmaz. MultiGate VPN onları yalnızca harici süreç olarak çalıştırır.

## Sorumluluk reddi

MultiGate VPN bağımsız bir açık kaynak projesidir. **Fortinet, Inc. ile bir bağlantısı yoktur, Fortinet tarafından onaylanmamış ve desteklenmemektedir.** Fortinet, FortiGate, FortiClient ve FortiToken, Fortinet, Inc.'in ticari markalarıdır ve burada yalnızca uyumluluğu belirtmek için anılmıştır.
