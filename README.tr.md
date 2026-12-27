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

- **Aynı anda birden çok tünel, farklı protokoller.** Fortinet SSL VPN, Fortinet IPsec, OpenConnect (Cisco AnyConnect, Palo Alto GlobalProtect, Ivanti/Pulse, F5, Array), WireGuard ve OpenVPN profilleri yan yana açık durabilir. Her biri kendi arayüzünde çalışır.
- **Menü çubuğu öncelikli.** Bağlanmak ve kesmek menü çubuğundan yapılır. Hangi tünellerin açık olduğunu tik işaretleri, kaç tane açık olduğunu simgenin yanındaki sayı gösterir. En az bir tünel açıkken üç oktan yukarı sürekli yeşil bir ışık akar; bağlanırken sayının yerinde bir halka döner. Menünün en üstünde uygulamanın adı ve ne işe yaradığı, ardından profilleriniz yer alır.
- **Girişte başlat** (0.8.10'da yeni, macOS ve Windows). Menüde **Girişte başlat** onay kutusu var. 0.8.10 ilk açıldığında açılır; istemezseniz oradan kapatın. Uygulama gizli başlar, yalnızca menü çubuğu (tepsi) simgesi görünür. macOS'ta **Sistem Ayarları › Genel › Giriş Öğeleri ve Uzantılar**'da listelenir ve yalnızca uygulama `/Applications` klasöründen çalışıyorsa kullanılabilir; Windows'ta kullanıcıya ait `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` kaydıdır. **Uygulama açılınca bağlan** seçili profiller böylece oturum açılınca da bağlanır.
- **Ağ çakışması uyarısı.** Uygulama yönlendirme tablosunu okur ve şu durumlarda uyarır:
  - iki tünel aynı alt ağa yönlendiriyorsa (örneğin iki müşteri de `192.168.1.0/24` kullanıyorsa),
  - bir tünel yerel ağınızla çakışıyorsa (profilde buna izin verdiyseniz uyarı değil, bilgi olarak gösterilir),
  - bir ağ geçidi bütün trafiği kendi üzerinden geçiriyorsa (full tunnel),
  - bir IPsec ağ geçidi başka bir tünelin taşıdığı bir ağı, başka bir tünelin ağ geçidi adresini ya da özel olmayan (genel) bir ağı bildiriyorsa (0.8.2'de yeni, macOS). Duruma göre ağ tünele alınmaz ya da uyarıyla alınır; bkz. [IPsec rota koruması](#ipsec-rota-koruması).
- **FortiClient'tan profil aktarma.** İlk açılışta mevcut SSL VPN profillerinizi (ad, sunucu, port, kullanıcı) ve ön paylaşımlı anahtar kullanan IPsec profillerinizi (ad, sunucu, kullanıcı, IKE sürümü, DH grubu, PFS, mod, yerel kimlik) içeri alır. FortiClient ön paylaşımlı anahtarı şifreli sakladığı için onu bir kez kendiniz girersiniz.
- **strongSwan ile Fortinet IPsec.** IKEv1 agresif mod (isteğe bağlı ana mod), ön paylaşımlı anahtar ve XAuth, mode-config ile sanal IP ve ağ geçidinin gönderdiği split-tunnel ağları. Seçenek olarak IKEv2 de var: ön paylaşımlı anahtar ve EAP ile, yalnızca ön paylaşımlı anahtarla (0.3.1) ya da ağ geçidi sertifikası ve EAP ile (0.4.0). Sonuncusunda ağ geçidi kendini alan adına verilmiş bir Let's Encrypt sertifikasıyla kanıtlar, kullanıcı adı ve parolayla girilir, ön paylaşımlı anahtar yoktur. DH grubu (2, 5, 14, 15, 16, 19, 20, 21), PFS, yerel kimlik ve gerekirse tünelden geçecek ağlar ayarlanabilir. 0.3'te yeni. IKEv1 XAuth, IKEv2 yalnız PSK ve IKEv2 sertifika + EAP gerçek FortiGate'lerde denendi; IKEv2 PSK + EAP henüz denenmedi.
- **FortiGate kurulum rehberi.** Profil penceresinin kenar çubuğunda **FortiGate kurulum rehberi**'ne tıklayın. Dört dial-up IPsec şablonundan birini seçin (IKEv2 sertifika + EAP, IKEv2 yalnız PSK, IKEv2 PSK + EAP, IKEv1 PSK + XAuth) ve kendi değerlerinizi girin. Sayfa FortiGate CLI komutlarını ve istemcide seçilecek profil ayarlarını üretir, her şablonun hangi platformlarda denendiğini gösterir. Komutlar yerelde üretilir, hiçbir yere gönderilmez. Bkz. [docs/FORTIGATE.md](docs/FORTIGATE.md) (İngilizce).
- **Gizli bilgiler macOS Anahtar Zinciri'nde durur** (Windows'ta Kimlik Bilgisi Yöneticisi'nde). Parolalar, IPsec ön paylaşımlı anahtarları, WireGuard ve OpenVPN yapılandırmaları profil dosyasına asla yazılmaz.
- **İlk kullanımda sertifika onayı** (SSL VPN ve OpenConnect). Tanınmayan bir sunucu sertifikasının SHA-256 özeti gösterilir, tek tıkla güvenirsiniz.
- **FortiToken / tek kullanımlık kod desteği** (SSL VPN ve OpenConnect profilleri). Profil başına açılır, bağlanmadan önce kod sorulur. IPsec profillerinde henüz yok.
- **WireGuard yapılandırmaları güvende.** Yapılandırmayı yapıştırın ya da `.conf` dosyasını açın. Anahtar Zinciri'nde saklanır. Root olarak kabuk komutu çalıştıracak `PreUp`/`PostUp` türü satırlar reddedilir.
- **OpenVPN profilleri** (macOS'ta 0.6.0'dan beri, Windows'ta 0.7.0'da yeni; henüz üretimdeki bir sunucuda denenmedi). `.ovpn` yapılandırmasını yapıştırın ya da dosyadan açın. Anahtar Zinciri'nde saklanır ve istemci seçeneklerinden oluşan bir izin listesiyle denetlenir: betik çalıştıran, eklenti yükleyen ya da dosya okuyan seçenekler reddedilir, sertifika ve anahtarlar satır içi (`<ca>…</ca>`) olmalıdır. Kullanıcı adı ve parola yalnızca yapılandırmada `auth-user-pass` varsa sorulur. Sunucu sertifikasını OpenVPN, yapılandırmanın kendi `<ca>` bloğuna (ya da `peer-fingerprint` satırına) göre doğrular; ilk kullanımda sertifika onayı burada yoktur. Bkz. aşağıdaki [OpenVPN sınırları](#openvpn-sınırları).
- **IPsec profillerinde tünel DNS'i (split DNS)** (macOS'ta 0.8.0'dan beri; Windows'ta 0.8.2'de yeni, henüz gerçek bir tünelde denenmedi). Şirketin iç alan adlarını (ör. `corp.example.local`) ve DNS sunucusunu (ör. `10.0.0.10`) profile yazın. Tünel açıkken yalnızca bu alanlarla biten adlar tünelin içinden o sunucuya sorulur; öteki adlar her zamanki gibi çözülür. Bkz. [Tünel DNS'i](#tünel-dnsi).
- **Her profil için canlı günlük ve tünel bilgisi:** tünel IP'si, arayüz, süre ve yönlendirilen ağlar. Günlük ayrıca `~/Library/Logs/MultiGate VPN/<profil>.log` dosyasına, rota analizi sonuçları ve uyarılarla birlikte yazılır (yaklaşık 1 MiB, artı bir eski dosya).
- **Sahipsiz tünel kalmaz.** Uygulama nasıl kapanırsa kapansın (Çık, çökme, zorla çıkma, oturumu kapatma), tünelleri de onunla birlikte iner.
- **Profil listesinde sağ tık menüsü** (0.8.1'de yeni). Bir profile sağ tıklayın (ya da Shift+F10'a basın): **Bağlan** / **Bağlantıyı kes**, **Düzenle**, **Kopya oluştur** (0.8.21'de yeni), **Yeni profil** ve **Profili sil**. Silmek için menü içinde ikinci kez tıklamak gerekir. Kopya, bütün ayarları ve kayıtlı parolayı ya da yapılandırmayı taşır; yalnız açılışta kendiliğinden bağlanmaz.
- **GitHub Releases üzerinden otomatik güncelleme** (0.5.1'de yeni). Uygulama açıldıktan 20 saniye sonra, ardından 6 saatte bir yeni sürüm olup olmadığına bakar (denetim yapılamazsa 15 dakika sonra yeniden). Yeni sürüm bulunursa menüde ve pencerede gösterilir; **Yükle ve yeniden başlat**'a tıklamadan hiçbir şey kurulmaz. Kurulum uygulamayı yeniden başlattığı için açık tüneller önce kapatılır. Güncelleme 0.8.22 ya da sonrasından kuruluyorsa, yeniden başlayan uygulama açık olan profillere yeniden bağlanır; her bağlantıda parola ya da doğrulama kodu isteyen bir profil varsa onun yerine pencere o profilde açılır. Her güncelleme imzalıdır ve imzası uygulamaya gömülü açık anahtarla eşleşmezse kurulmaz. 0.8.2'den itibaren uygulama sürümü indirilen güncellemenin içinden de okur; duyurulan sürümle aynı değilse ya da kurulu sürümden yeni değilse hiçbir şey kurulmaz, tünelleriniz açık kalır. 0.8.0'dan itibaren menüde **Güncellemeleri denetle** de var; profil penceresinin kenar çubuğunun altında uygulamanın ve çalışan yardımcının sürümü görünür (`Sürüm 0.8.0 · yardımcı 0.8.0`).

## Nasıl çalışır?

MultiGate VPN **Rust** ile, **[Tauri 2](https://tauri.app)** üzerinde yazıldı. VPN protokollerini kendisi uygulamaz. Kendini kanıtlamış açık kaynak motorları her profil için ayrı ayrı çalıştırır ve durumlarını yerel bir menüde gösterir:

- **Fortinet FortiGate SSL VPN protokolü** için **[openfortivpn](https://github.com/adrienverge/openfortivpn)**
- **Fortinet FortiGate IPsec** (dial-up, IKEv1 XAuth, IKEv2 PSK + EAP, IKEv2 sertifika + EAP ya da IKEv2 yalnız PSK) için **[strongSwan](https://www.strongswan.org/)** (`charon`)
- Cisco AnyConnect, Palo Alto GlobalProtect, Ivanti (Pulse) Connect Secure, Juniper, F5 ve Array için **[OpenConnect](https://www.infradead.org/openconnect/)**
- **[WireGuard](https://www.wireguard.com/)** (`wg-quick` ve `wireguard-go`)
- `.ovpn` profilleri için **[OpenVPN](https://openvpn.net/community/)** 2.7 (macOS'ta Homebrew'dan, Windows'ta resmî OpenVPN Community yükleyicisinden)

```
 menü çubuğu / pencere (Tauri, HTML)
            │
   multigate-vpn (Rust)  ── Anahtar Zinciri, profiller, yönlendirme analizi
            │ launchd servis soketi (macOS 13+) ya da sudo (macOS 12, geliştirme derlemeleri)
   multigate-helper (Rust, root, uygulama paketinin içinde)  ── her parametreyi denetler
            │
   openfortivpn / openconnect / wg-quick / charon / openvpn  ──  ppp0, utun4, utun5 …  ──  ağ geçidi A, B, C …
```

0.8.0'dan itibaren root yardımcısı uygulamanın içinde gelir (`Contents/MacOS/multigate-helper`). macOS 13 ve sonrasında yayın derlemeleri onu `SMAppService` ile bir launchd servisi olarak kaydeder: uygulama soketine bağlanınca launchd servisi başlatır, servis çağıranın imzalı MultiGate VPN uygulaması olduğunu denetler ve 30 saniye boşta kalınca çıkar. Uygulamayla birlikte güncellenir. macOS 12'de ve geliştirme derlemelerinde uygulama 0.7.x'teki yolu kullanır: `/usr/local/libexec` altında bir kopya ve tek bir `sudoers` kuralı.

Bütün IPsec profilleri tek bir `charon` sürecini paylaşır, çünkü UDP 500 ve 4500'ü yalnızca bir süreç dinleyebilir. Yardımcı onu ilk IPsec bağlantısında başlatır, son bağlantı kapanınca durdurur.

Bu, macOS'taki yapı. Hâlâ geliştirilen Windows sürümünde root yardımcısı yoktur: IPsec için Windows'un yerleşik IKEv2 istemcisi, OpenVPN için resmî OpenVPN yükleyicisiyle gelen Interactive Service kullanılır ([aşağıda](#windows-geliştiriliyor)).

Ayrıntılar [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) dosyasında.

## Platform ve protokol desteği

| Platform | Durum |
|---|---|
| macOS 12+ (Apple Silicon, Intel) | ✅ Var. macOS 12'de yardımcı 0.7.x'teki gibi `sudo` ile kurulur; 0.9.0'ın macOS 13 istemesi planlanıyor. |
| Linux | 🛠 Planlandı, Windows'tan sonra. openfortivpn, strongSwan, OpenConnect, OpenVPN ve WireGuard orada zaten çalışıyor, iş büyük ölçüde paketlemeden ibaret. |
| Windows | 🧪 0.7.0'dan beri önizleme. İki profil türü: Windows'un yerleşik IKEv2 istemcisiyle Fortinet **IPsec** IKEv2 (sertifika + EAP) ve kendi kurduğunuz resmî OpenVPN Community istemcisiyle **OpenVPN** (0.7.0'da yeni). Önizleme yükleyicileri (x64 ve ARM64) Releases sayfasında; 0.8.11'den itibaren x64 yükleyici ARM64 Windows'ta da çalışır (aşağıya bakın); kod imzalı değiller, SmartScreen uyarır. Bkz. [Windows (geliştiriliyor)](#windows-geliştiriliyor). Windows'ta Fortinet SSL VPN planlanmıyor ([yol haritası](docs/ROADMAP.md)). |
| Android | Değerlendiriliyor. Henüz çalışma başlamadı. |

Bütün platformlar tek bir sürüm numarasını paylaşacak.

| VPN protokolü | Durum |
|---|---|
| Fortinet FortiGate **SSL VPN** | ✅ openfortivpn ile, gerçek ağ geçitlerinde denendi |
| Fortinet FortiGate **IPsec** (IKEv1 XAuth, IKEv2 PSK + EAP, IKEv2 sertifika + EAP, IKEv2 yalnız PSK) | ✅ strongSwan ile, 0.3'te yeni. IKEv1 XAuth, IKEv2 yalnız PSK ve IKEv2 sertifika + EAP (0.4'te yeni) gerçek FortiGate'lerde denendi; 🧪 IKEv2 PSK + EAP henüz denenmedi, deneyimlerinizi bekliyoruz. |
| Cisco AnyConnect, Palo Alto GlobalProtect, Ivanti (Pulse), Juniper, F5, Array | 🧪 OpenConnect ile. 0.2'de yeni, henüz gerçek sunucularda denenmedi; deneyimlerinizi bekliyoruz. |
| WireGuard | 🧪 wg-quick ile. 0.2'de yeni, henüz gerçek sunucularda denenmedi; deneyimlerinizi bekliyoruz. |
| OpenVPN | 🧪 OpenVPN 2.7 ile. macOS (Homebrew) 0.6.0'da yeni, henüz gerçek sunucularda denenmedi. Windows (OpenVPN Community 2.7+) 0.7.0'da yeni, yalnızca sanal makinede bir test sunucusuyla denendi (uygulama penceresi üzerinden de, uzaktan sürülerek); üretimdeki bir sunucuda henüz denenmedi. Deneyimlerinizi bekliyoruz. Linux: 🛠 planlandı. |

✅ gerçek ağ geçitlerinde denendi · 🧪 kodlandı, henüz gerçek ağ geçitlerinde denenmedi · 🛠 planlandı

## Kurulum (kaynaktan)

Gerekenler: macOS 12+, [Homebrew](https://brew.sh), [Rust](https://rustup.rs) ve Tauri CLI.

```bash
brew install openfortivpn                    # Fortinet SSL VPN
brew install openconnect wireguard-tools     # isteğe bağlı: OpenConnect ve WireGuard profilleri
brew install strongswan                      # isteğe bağlı: Fortinet IPsec profilleri
brew install openvpn                         # isteğe bağlı: OpenVPN profilleri
cargo install tauri-cli --version "^2"

git clone https://github.com/hzkucuk/multigate-vpn.git
cd multigate-vpn
cargo build --release -p multigate-helper   # root yardımcısı uygulamanın içine paketlenir
cd src-tauri && cargo tauri build --debug
open ../target/debug/bundle/macos/"MultiGate VPN.app"
```

Kaynaktan derlerken `--debug` kullanın. Yardımcı servisi yalnızca projenin Developer ID'siyle imzalanmış uygulamayı kabul eder; kendi derleyip imzaladığınız bir yayın derlemesi macOS 13 ve sonrasında servisi kullanamaz. Debug derlemesi her zaman `sudo` yolunu kullanır (bkz. aşağıdaki "İlk kullanım"). Kendi Developer ID'nizle imzaladığınız bir çatal yürütüyorsanız `helper/src/daemon.rs` içindeki tanımlayıcıyı ve ekibi değiştirin.

Kalıcı kullanmak isterseniz uygulamayı `/Applications` klasörüne taşıyın.

## İlk kullanım

1. Uygulamayı `/Applications` klasörüne taşıyın ve oradan açın. Disk imajından ya da başka bir klasörden açmak yardımcı servisi için yetmez.
2. Menü çubuğundaki MultiGate simgesine (tek gövdede birleşen üç kol) tıklayın ve **Profilleri yönet…**'i seçin.
3. Yardımcıyı hazırlayın. Pencere ne gerektiğini gösterir:
   - **macOS 13 ve sonrası (yayın derlemeleri):** **Yardımcıyı etkinleştir**'e basın. macOS ardından izin isteyebilir: **Sistem Ayarları › Genel › Giriş Öğeleri ve Uzantılar**'ı (macOS 13 ve 14'te **Giriş Öğeleri**) açın ve **Arka Planda İzin Ver** altında **MultiGate VPN**'i açın. **Sistem Ayarları'nı aç** düğmesi bu sayfayı açar. Parola sorulmaz, `sudoers` kuralı yazılmaz. Hesabınız yönetici olmalıdır.
   - **macOS 12 ve geliştirme derlemeleri:** **Yardımcıyı kur**'a basın. macOS yönetici parolanızı **bir kez** sorar. Bu adım yardımcıyı `/usr/local/libexec` altına kopyalar ve tek bir `sudoers` kuralı ekler.

   [İki yolun tam olarak ne yaptığı burada.](docs/SECURITY.md)
4. Her profilin parolasını girip **Kaydet**'e basın. IPsec profilleri ön paylaşımlı anahtarı da ister; "sertifika + EAP" profillerinde ön paylaşımlı anahtar yoktur. OpenVPN profilleri `.ovpn` yapılandırmasını ister; kullanıcı adı ve parola yalnızca yapılandırmada `auth-user-pass` varsa gerekir.
5. Bağlanın. Bir ağ geçidine ilk SSL VPN ya da OpenConnect bağlantısında sertifika özeti gösterilir. Kontrol edip güvenin.

### Yardımcı servisi (0.8.0'da yeni)

- **0.7.x'ten geçiş.** Servis ilk çalıştığında 0.7.x'in `sudoers` kuralını (`/etc/sudoers.d/multigate-vpn`) yalnızca dosya uygulamanın yazdığıyla birebir aynıysa siler, ardından eski yardımcıyı (`/usr/local/libexec/multigate-helper`) siler. Parola gerekmez. 0.1.0'dan kalan dosyalara (`fortimenu`) dokunulmaz.
- **Güncellemeler.** Yardımcı uygulamanın parçası olduğu için güncelleme ikisini birlikte değiştirir. macOS verdiğiniz izni korur; yardımcı için ayrı bir **Güncelle** adımı ya da parola sorusu yoktur.
- **Onar.** Servis kayıtlı olduğu hâlde yanıt vermiyorsa, örneğin izin Sistem Ayarları'nda kapatıldıysa ya da uygulamanın içindeki yardımcı değiştirildiyse, pencerede **Onar** görünür. Servisin kaydını silip yeniden kaydeder. macOS izni geri çektiyse önce Sistem Ayarları'nda yeniden izin verin.
- **Bir Mac'te birden çok kullanıcı** (0.8.2'de yeni). Mac'teki her yönetici hesabı servisi kullanabilir. Yardımcı her tüneli kimin açtığını kaydeder: uygulama yalnız sizin tünellerinizi listeler, başka bir kullanıcının tünelini kapatamaz. Profil adları ise kullanıcıya göre ayrılmaz: başka bir kullanıcının aynı profil kimliğiyle açık tüneli varken sizinki bağlanmaz, pencerede "Bu profil adıyla başka bir kullanıcının tüneli açık" yazar. Bu, yanlışlıkları önler; yöneticiler arasında bir güvenlik sınırı değildir. Eski bir yardımcının açtığı tünellerin sahibi yoktur, herkese görünür. Bkz. [SECURITY.md](docs/SECURITY.md) (İngilizce).

## Bilinmesi gerekenler

- **Split tunnel isteyin.** İki tünelin aynı anda çalışabilmesi için ağ geçitlerinden hiçbiri varsayılan yolu (default route) dağıtmamalı. MultiGate VPN bu durumda uyarır.
- **Yeniden bağlanmadan sonra IPsec (0.7.0'da düzeltildi).** Önceki sürümlerde FortiGate bağlantıyı düşürüp uygulama yeniden bağlandığında, IPsec tüneli bağlı görünürken ağına giden yol tünelin dışından gidebiliyordu; tünelin arkasındaki hiçbir yere ulaşılamıyordu. O sürümlerde bütün IPsec profillerini birden kesip yeniden bağlamak sorunu çözer. 0.7.0'dan itibaren bu rotaları yardımcı kendisi kurar, denetler ve tünel açıkken bozulursa onarır.
- **Çakışan müşteri ağlarına** iki tünelden aynı anda ulaşılamaz. Uygulama hangi alt ağların çakıştığını gösterir; o adreslere giden trafiği tünellerden yalnızca biri taşıyabilir.
- **0.8.2'ye güncelleme.** 0.8.2 root yardımcısını değiştirir. Yardımcı servisinde yeni yardımcı güncellemeyle birlikte gelir; ama 0.8.0 ya da 0.8.1'in başlattığı servis, tüneller onu meşgul tuttukça eski yardımcıyla çalışmayı sürdürür. **Güncellemeden sonra bir kereliğine bütün tünelleri kesin ve 40 saniye bekleyin**, sonra yeniden bağlanın. 0.8.2'den sonraki güncellemelerde servis yeni yardımcıyla kendiliğinden yeniden başlar. macOS 12'de pencerede **Güncelle** görünür ve parolanız bir kez sorulur.
- **FortiOS 7.6.3 ve sonrası** SSL VPN tünel modunu bırakıp IPsec'e geçiyor. Bu sürümlerdeki ağ geçitleri için **Fortinet IPsec** profili kullanın. IPsec desteği 0.3'te yeni. IKEv1 XAuth, IKEv2 yalnız PSK ve IKEv2 sertifika + EAP gerçek FortiGate'lerde denendi; IKEv2 PSK + EAP henüz denenmedi. Neyin çalışıp neyin çalışmadığını bildirirseniz seviniriz.
- **strongSwan'ı 6.2.0 ya da üstüne güncelleyin** (bütün IPsec tünelleri kapalıyken `brew upgrade strongswan`). Önceki sürümlerde yayımlanmış bir açık var (CVE-2026-132811): kullanıcı adı isteyen IKEv2 kiplerinde (EAP) bağlantının arasına girebilen biri parolanızın özetini alıp çevrimdışı kırmayı deneyebilir. Uygulama strongSwan sürümünü denetlemez.
- **0.4'te IPsec sınırları:**
  - FortiToken / tek kullanımlık kod henüz yok,
  - istemci sertifikası yok. İstemci ön paylaşımlı anahtar ve XAuth (IKEv1) ya da EAP-MSCHAPv2 (IKEv2) ile, yalnızca ön paylaşımlı anahtarla (IKEv2, "yalnız PSK") ya da kendini sertifikayla kanıtlayan bir ağ geçidine EAP-MSCHAPv2 ile (IKEv2, "sertifika + EAP", 0.4'te yeni) girer. Yalnız PSK'da anahtarı bilen herkes bağlanabilir, kişiye özel giriş yoktur; yalnızca ağ geçidi böyle kurulmuşsa kullanın,
  - "sertifika + EAP" yalnızca Let's Encrypt sertifikası kabul eder: sertifika, yardımcının içine gömülü ISRG Root X1 ya da X2'ye zincirlenmeli (sistem anahtar zinciri ve başka sertifika makamları kullanılmaz) ve konusu birebir `CN=<sunucu adı>` olmalı (`CN=*.example.com` gibi joker ad eşleşmez). Ağ geçidi IKE kimliği olarak da bu konuyu (DN) göndermeli; FortiGate yerel kimliği (`localid`) boş bırakıldığında (varsayılan) böyle yapar. FortiGate kimlik olarak alan adı gönderiyorsa (`localid` ayarlıysa) bağlantı kurulmaz. Profildeki sunucu IP değil, bu alan adı olmalı; kullanıcı adı ya da yerel kimlik sunucu adıyla aynı olamaz. İptal (CRL/OCSP) denetimi yapılmaz,
  - ön paylaşımlı anahtarlı kiplerde ağ geçidi kendini bağlandığınız IP adresiyle tanıtmalı. Modem ya da başka bir yönlendirici arkasındaki ağ geçidi bunun yerine iç adresini gönderebilir (günlükte `IDir '192.168.x.x' does not match to …`). 0.8.14'ten itibaren profildeki **Ağ geçidinin kimliği farklı olabilir** seçeneği bu kimliği kabul eder; ön paylaşımlı anahtar yine denetlenir. Varsayılan olarak kapalıdır ve yalnız macOS'ta vardır. IKEv1 strongSwan ağ geçidiyle ve gerçek bir FortiGate'te denendi; IKEv2 ile henüz denenmedi,
  - eski ve sıkı ayarlı ağ geçitleri (0.8.14'ten itibaren, yalnız macOS): yalnız ön paylaşımlı anahtarla IKEv1 (XAuth yok), faz 2 için ayrı DH grubu, DH 17, 18 ve 28-31, yerel kimliğin alan adı, grup adı (Key ID) ya da e-posta olarak gönderilmesi ve iki ek şifre listesi: **Geniş** (AES-192, SHA-384/512) ve **Eski cihaz** (3DES, MD5). 3DES, MD5 ve DH 2 zayıftır; yalnız ağ geçidi daha iyisini sunmuyorsa kullanın. Tek DES ve DH 1 desteklenmez. Bunlar Linux'taki bir strongSwan ağ geçidiyle denendi; macOS çekirdeğiyle ve gerçek bir ağ geçidiyle henüz denenmedi,
  - uzak ağ, Mac'inizin bulunduğu ağla aynıysa (ör. ikisi de `192.168.1.0/24`) tünel varsayılan olarak reddedilir. 0.8.15'ten itibaren profildeki **Yerel ağımla çakışsa da tünele al** seçeneği bu adresleri karşı tarafa gönderir. Tünel açıkken kendi ağınızdaki cihazlara (yazıcı, NAS, yerel DNS sunucusu) ulaşamazsınız; modem ve internet çalışmayı sürdürecek şekilde tasarlandı, modemin trafiği tünele girecek olursa tünel indirilir. Karşı tarafta modeminizle ya da Mac'inizle aynı adresi taşıyan cihaza (çoğu zaman `192.168.1.1`) ulaşılamaz. Yalnız macOS'ta; IKEv1 ile gerçek bir FortiGate'te denendi,
  - FortiClient'ın kendi IPsec bağlantısı aynı anda açıksa ikisi de UDP 500 ve 4500'ü ister ve bağlantı kurulamaz. Önce FortiClient'taki bağlantıyı kesin,
  - IKEv2 tüneli, bağlanırken Mac'in kullandığı yerel adrese bağlanır (0.8.9'dan itibaren). Önceden başka bir VPN uygulaması (WireGuard, FortiClient) tünelini açınca strongSwan bütün IKEv2 tünellerini yeniden kuruyor, tüneller 10 saniye kadar kopuyordu. Başka bir ağa geçerseniz (yerel adres kalkarsa) tünel 20 saniye içinde indirilir ve uygulama yeniden bağlar. 0.8.12'den itibaren bu yalnız otomatik yeniden bağlanması açık (ve tek kullanımlık kod sormayan) profillerde geçerli; öteki IKEv2 profilleri adrese bağlanmaz, strongSwan ağ değişikliğini 0.8.9 öncesindeki gibi izler,
  - ağ geçidinin gönderdiği DNS sunucuları uygulanmaz (diğer motorlarda olduğu gibi). 0.8.0'dan itibaren bunları profilde ayarlayabilirsiniz, bkz. [Tünel DNS'i](#tünel-dnsi),
  - ağ geçidine yalnızca IPv4 üzerinden bağlanılır,
  - ön paylaşımlı anahtarla ağ geçidi kendini bağlandığınız adresle tanıtmalı. NAT arkasındaki ya da kendi yerel kimliği ayarlı bir FortiGate henüz desteklenmiyor. "Sertifika + EAP"ta ağ geçidi kendini bunun yerine sertifikasının konusuyla (`CN=<sunucu adı>`) tanıtır,
  - bir ağ geçidine aynı anda tek IPsec bağlantısı açılabilir. Ayrıca sunucu adı bu profilin kullanıcı adına ya da yerel kimliğine eşit olan başka bir IPsec profili açıkken (ya da tersi) profil bağlanmaz,
  - IKEv2'de FortiGate split ağlarını strongSwan'ın okumadığı bir biçimde gönderir. Ağ geçidinde phase 2'nin yerel seçicisi bu ağlara ayarlanmazsa (`phase2-interface` içinde `set src-subnet …`) ya da ağlar profilde **Tünelden geçecek ağlar** alanına yazılmazsa tünel tam tünel olur (IKEv1'de bu alana yalnızca bir ağ yazılabilir).
- SAML / SSO ile giriş henüz desteklenmiyor. Parola ve tek bir koddan fazlasını isteyen OpenConnect girişleri de desteklenmiyor.
- `wg-quick`, WireGuard yapılandırmasındaki `DNS =` satırını bütün ağ servislerine uygular. Başka tüneller de açık olacaksa bu satırı kaldırın.
- **Otomatik güncelleme 0.7.0 ile başlıyor.** 0.7.0, güncelleyiciyi içeren ilk yayımlanmış sürüm; ondan önceki sürümler bir kez elle güncellenmeli. Yardımcı servisiyle (macOS 13+, 0.8.0'dan itibaren) güncelleme hiç yönetici parolası istemez. `sudo` yolunda (macOS 12) root yardımcısını değiştiren bir güncellemeden sonra profil penceresinde yeniden **Güncelle** görünür ve parola bir kez sorulur.
- **Aynı anda tek kopya** (0.7.1'de yeni). Uygulamayı yeniden açmak çalışan kopyanın penceresini öne getirir. Çalışan kopya birkaç saniye içinde yanıt vermezse (takılmışsa) kapatılır, yerine yenisi açılır.

### IPsec rota koruması

0.8.2'de yeni, yalnız macOS. Bir IPsec tünelinin ağlarını ağ geçidi belirler. Yardımcı bu ağları kurmadan önce açık olan diğer tünellerle karşılaştırır:

- **Tünele alınmaz:** başka bir tünelin taşıdığı /16 ya da daha dar bir ağın içinde kalan ağ ve tam olarak başka bir tünelin ağ geçidi adresi olan ağ.
- **Uyarıyla alınır:** başka bir tünelin daha geniş (/8–/15) ağının içindeki ağ (hangi tünel önce bağlanmış olursa olsun dar rota kazanır) ve özel adres alanı dışındaki genel bir ağ.
- **Diğer ağ geçitleri korunur:** bu tünelin ağları başka bir tünelin ağ geçidini kapsıyorsa (ör. tam tünel), yardımcı o ağ geçidine yönlendiriciniz üzerinden bir rota ekler; öbür tünel çalışmaya devam eder.
- **Kurulu ağlar kalır:** sonradan bağlanan bir tünel, açık olan bir tünelin ağlarını elinden alamaz.

Bu durumlar profil penceresinde tek bir uyarı olarak görünür. Yardımcı diğer tünellerin ağ geçitlerini strongSwan'da, kendi başlattığı motorların bağlantılarında, OpenVPN'in günlüğünde ve WireGuard (wireguard-go) arayüzlerinde bulur. Apple'ın NetworkExtension çatısıyla yazılmış VPN uygulamalarının (resmî WireGuard uygulaması, FortiClient) ağ geçitlerini göremez. Bir tünel sonradan açılır ve ağ geçidi bu tünelin zaten kurduğu ağların altında kalırsa o ağ geçidine koruma rotası kurulmaz. Bkz. [SECURITY.md](docs/SECURITY.md#known-trade-offs) (İngilizce).

### Tünel DNS'i

macOS'ta 0.8.0'da, Windows'ta 0.8.2'de yeni (bkz. [Windows'ta tünel DNS'i](#windowsta-tünel-dnsi)). Yalnızca **IPsec** profillerinde; diğer motorlar [yol haritasında](docs/ROADMAP.md).

Uygulama ağ geçidinin gönderdiği DNS sunucularını uygulamaz (FortiGate IKEv2 kurulumları çoğu zaman hiç göndermez). Bu yüzden şirketin alan adı altındaki adlar her zamanki DNS'inizle çözülür; dış adrese çıkabilir ya da hiç çözülmeyebilir. Tünel DNS'i yalnızca bu adları tünelin içinden şirketin DNS sunucusuna sorar.

- **Alanlar.** Profil penceresinde: **Tünel DNS'i: alan adları** (en çok 8 alan, ör. `corp.example.local`) ve **DNS sunucusu** (bir ya da iki IPv4 adresi, ör. `10.0.0.10`). İkisi birlikte gerekir, ya da hiçbiri. Tek etiketli alanlar (`corp`, `lan`) ve ASCII dışı karakter içeren (IDN) alan adları desteklenmiyor.
- **Nasıl çalışır?** Tünel açılınca yardımcı her alan için `nameserver` satırları içeren bir `/etc/resolver/<alan>` dosyası yazar. macOS o alanla biten adları bu sunucuya sorar; öteki adlar her zamanki gibi çözülür. Tünel kapanınca dosyalar silinir. Çökme ya da elektrik kesintisinden kalan dosyalar yardımcı servisi bir sonraki başladığında ya da bir IPsec tüneli açılırken veya kapanırken silinir.
- **Ağ geçidinin adı.** Bir alan profilin kendi ağ geçidi adını kapsayamaz: ağ geçidi `vpn.example.com` ise `example.com` eklenemez, çünkü bağlantı düşünce yeniden bağlanmak için ad yalnızca tünelden ulaşılan bir sunucuya sorulurdu. `corp.example.local` olur.
- **Sunucu tünelin içinde olmalı.** Bir DNS sunucusu tünelin taşıdığı ağların içinde değilse tünel DNS'i kurulmaz, günlükte uyarı görünür. Tünel açık kalır. 0.8.2'den itibaren yalnız tünelin gerçekten kurduğu ağlar sayılır, başka bir tünele bırakılan ağlar sayılmaz.
- **Sunucu denetimi** (0.8.1'de yeni). Tünel açılınca uygulama, listedeki her sunucuya, ona giden yol tünelden geçiyorsa, tek bir DNS sorusu gönderir. Sunucu yanıt vermezse ya da tünelden ulaşılmıyorsa profil penceresinde uyarı görünür (sık rastlanan sebep: DNS sunucusu yerine bir web sunucusunun adresinin yazılması). 0.8.8'den itibaren uyarı, birkaç saniye arayla yapılan üç deneme de olumsuz çıkarsa görünür; uyarı varken denetim 30 saniyede bir yinelenir, sunucu yanıt vermeye başlayınca uyarı kendiliğinden kalkar.
- **Değişiklikler sonraki bağlantıda geçerli olur.** Bağlı bir profili kaydetmek tünelini yeniden kurmaz; bağlantıyı kesip yeniden bağlanın. 0.8.1'den itibaren pencere kaydederken bunu söyler.
- **Başka dosyalara dokunulmaz.** Her dosya bir işaret satırıyla başlar (`# multigate-vpn <profil>`). `/etc/resolver` içinde bu profilin işaretini taşımayan bir dosya (sizin, başka bir programın ya da başka bir profilin) değiştirilmez; bunun yerine günlükte uyarı görünür.
- **Denetlemek.** `scutil --dns` etkin çözücüleri listeler. `dig` ve `nslookup` `/etc/resolver`'ı kullanmaz; `dscacheutil -q host -a name <ad>` ya da `ping` ile deneyin.

#### Windows'ta tünel DNS'i

0.8.2'de yeni. **Henüz gerçek bir tünelde denenmedi**: sanal makinede yalnızca Windows'un kuralları geri okuduğu doğrulandı (`Get-VpnConnectionTrigger -ConnectionName MultiGate-<profil kimliği>`).

- **Alanlar** macOS'takiyle aynı, IPsec profillerinde.
- **Nasıl çalışır?** Uygulama alan adlarını ve sunucuları, kendi telefon defterinizdeki profilin VPN girdisine NRPT kuralları olarak yazar. Windows bunları tünel açıkken uygular, kapanınca kaldırır. Yönetici yetkisi gerekmez.
- **Aynı alan iki profilde.** Önce bağlanan profil kullanır; diğer profilde uyarı görünür.
- **Sunucu tünelin içinde olmalı.** Bağlanınca uygulama her DNS sunucusuna giden yolun tünelden geçtiğini denetler. Geçmeyen bir sunucu varsa kuralları siler ve iç adlar tünel dışına sorulmasın diye bağlantıyı bir hatayla **keser**. Sunucuyu düzeltin ya da tünel DNS'i ayarlarını kaldırın. 0.8.1'deki DNS sorusu denemesi yalnız macOS'ta çalışır.
- **Denetlemek.** Tünel açıkken PowerShell'de `Get-DnsClientNrptPolicy` etkin NRPT kurallarını listeler.

### OpenVPN sınırları

OpenVPN desteği macOS'ta 0.6.0'da, Windows'ta 0.7.0'da yeni. **Henüz üretimdeki bir OpenVPN sunucusunda denenmedi**. macOS'ta Homebrew'un OpenVPN 2.7 ya da sonraki sürümü gerekir (`brew install openvpn`; yardımcı `openvpn`'i `/opt/homebrew/sbin` ve `/opt/homebrew/opt/openvpn/sbin` altında, Intel Mac'lerde `/usr/local` karşılıklarında arar). Windows'ta resmî OpenVPN Community istemcisi gerekir, bkz. [Windows'ta OpenVPN](#windowsta-openvpn). Yapılandırma profil kaydedilirken denetlenir; reddedilen satır hemen bildirilir.

Aksi yazılmadıkça aşağıdaki kurallar iki platformda da geçerlidir.

- **Yalnız istemci seçenekleri.** Her satır, istemci seçeneklerinden oluşan bir izin listesinde olmalı. Komut çalıştıran, eklenti yükleyen ya da dosya yolu alan seçenekler reddedilir: `up`, `down`, `route-up`, `script-security`, `plugin`, `config`, `log`, `status`, `management`, `http-proxy` ve benzerleri. `cipher none` ve `auth none` da reddedilir. Bilinmeyen seçenekler de reddedilir.
- **Satır içi sertifika ve anahtarlar.** `ca`, `cert`, `key`, `tls-auth`, `tls-crypt`, `tls-crypt-v2` ve `extra-certs` yalnızca satır içi blok olarak (`<ca>` … `</ca>`) kabul edilir, dosya adı olarak değil. Yapılandırmada `ca ca.crt` yazıyorsa dosyanın içeriğini bir `<ca>` bloğuna yapıştırın.
- **Parolalı özel anahtar desteklenmiyor.** Şifresiz anahtar içeren bir yapılandırma kullanın.
- **Yalnız `dev tun`.** TAP (`dev tap`) desteklenmiyor.
- **Sıkıştırma yok.** Yalnızca `compress stub`, `compress stub-v2`, `comp-lzo no` ve `allow-compression no` kabul edilir.
- **Kullanıcı adı ve parola** yapılandırmaya değil profile girilir: `auth-user-pass` tek başına durmalı (dosya adı almaz), satır içi `<auth-user-pass>` blokları reddedilir. Yanlış parolada yeniden denenmez, bağlantı girişimi biter. Tek kullanımlık kod (`static-challenge`) desteklenmiyor.
- **Üretilmiş profiller.** OpenVPN Access Server'ın ve kurulum betiklerinin sık eklediği satırlar (`setenv opt …`, `setenv FORWARD_COMPATIBLE 1`, `block-outside-dns`, `auth-retry interact`, `user nobody`, `group nogroup`) kabul edilir ve yok sayılır. Diğer `setenv` satırları ve `<connection>` blokları reddedilir; kaydetmeden önce bunları silin (`<connection>` bloğunun yerine düz `remote ana-makine port protokol` satırları yazılabilir).
- **macOS'ta DNS: sunucunun ittiği DNS uygulanmaz.** Yardımcı OpenVPN'i `--dns-updown disable` ile başlatır, çünkü OpenVPN'in macOS DNS betiği bölünmüş DNS kuramadığında birincil ağ servisinin DNS'ini ezebilir; bu da açık diğer tünelleri bozar.
- **Windows'ta DNS: yalnız eski biçim uygulanır.** `dhcp-option DNS …` ile itilen DNS sunucusu yalnızca o tünelin kendi bağdaştırıcısına yazılır. İtilen `block-outside-dns` ve yeni biçim `dns …` seçenekleri yok sayılır, çünkü bütün ad sorgularını tek bir tünele çekip diğerlerini bozarlar. Bedeli: `dns … resolve-domains` ile bölünmüş DNS de çalışmaz.
- **Tam tünel.** Sunucu `redirect-gateway` gönderirse bütün trafiğiniz o tünelden geçer. macOS'ta uygulama tam tünel uyarısını gösterir; Windows'ta henüz rota analizi olmadığı için uyarı da yoktur.

## Windows (geliştiriliyor)

Windows sürümü bir önizleme. Releases sayfasındaki yükleyiciler kod imzalı değil; SmartScreen kurmadan önce uyarır. Bugün şunları yapıyor:

- **İki profil türü.** [FortiGate kurulum rehberi](docs/FORTIGATE.md)'ndeki ilk şablon olan **IKEv2 sertifika + EAP** (EAP-MSCHAPv2) kullanan Fortinet IPsec profilleri ve **OpenVPN** profilleri (0.7.0'da yeni, bkz. [aşağıda](#windowsta-openvpn)). Profil penceresi Windows'ta yalnızca bu türleri listeler. Windows'ta Fortinet SSL VPN planlanmıyor. OpenConnect, WireGuard, IKEv1 ve IKEv2 "yalnız PSK" Windows'ta henüz yok; ileride gelebilir.

### Windows'ta Fortinet IPsec

- **Windows'un kendi IKEv2 istemcisi.** Tüneli strongSwan değil, Windows'a yerleşik IKEv2 istemcisi (RAS API) kurar. Yönetici yetkisi, root yardımcısı ya da sudoers kuralı yoktur.
- **Her tünel için bir süreç.** Uygulama her tünel için kendi `.exe`'sini `--ras-tunnel` kipinde başlatır. Bu süreç stdin'i kapanınca bağlantıyı keser; macOS'taki gibi tüneller uygulamadan uzun yaşamaz. Aynı profil iki kez bağlanamaz.
- **ARM64 Windows'ta x64 yükleyici** (0.8.11'de yeni). x64 derlemesi ARM64 Windows'ta öykünmeyle çalışırken Windows EAP girişini reddediyor (RAS hatası 691); aynı kod ARM64 için derlenince bağlanıyor. Bu yüzden x64 yükleyici uygulamanın yerel ARM64 kopyasını da taşır (`arm64\multigate-vpn-arm64.exe`); ARM64 Windows'ta x64 uygulama tünel sürecini bu kopyayla başlatır. Böylece tek yükleyici hem Intel/AMD hem ARM bilgisayarlarda çalışır. ARM64 yükleyici yine yayımlanır. Bir Windows 11 ARM sanal makinesinde denendi; x64 yükleyici henüz bir Intel/AMD bilgisayarda denenmedi.
- **Sabit şifreleme:** AES-GCM 128, SHA-256, DH grubu 14, PFS grubu 14. Profildeki DH grubu ve PFS ayarları kullanılmaz. FortiGate şablonu bu değerleri kabul eder.
- **Split tünel ağ geçidinden gelir.** Ağ geçidinin gönderdiği traffic selector'lar rota olur. Profildeki **Tünelden geçecek ağlar** listesi Windows'ta kullanılmaz; bu yüzden ağ geçidinde phase 2 `src-subnet` ayarlı olmalı (şablon bunu yapar).
- **VPN girdileri.** Her profil, kendi telefon defterinizde (`%APPDATA%\Microsoft\Network\Connections\Pbk\rasphone.pbk`) `MultiGate-<profil kimliği>` adlı bir girdi alır. Bu girdi Windows'un VPN ayarlarında görünür. Profil uygulamada silinince girdi de silinir.
- **Parola** Windows Kimlik Bilgisi Yöneticisi'nde saklanır ve tünel sürecine stdin'den verilir, asla argüman olarak verilmez.
- **Kopmalar** Windows'un RAS kopma bildirimiyle algılanır; yedek olarak durum 3 saniyede bir yoklanır. Yanlış parola (RAS hatası 645) otomatik yeniden denemeyi durdurur.
- **Tünel DNS'i** (0.8.2'de yeni, henüz gerçek bir tünelde denenmedi) VPN girdisindeki NRPT kurallarıyla; bkz. [Windows'ta tünel DNS'i](#windowsta-tünel-dnsi).

**Denendi:** Windows 11 ARM sanal makinede, iki gerçek FortiGate'e (iki farklı ağ geçidi) aynı anda bağlanıldı. Split rotalar doğruydu, trafik geçti.

### Windows'ta OpenVPN

0.7.0'da yeni. Yapılandırma kuralları macOS'takiyle aynıdır (bkz. [OpenVPN sınırları](#openvpn-sınırları)).

- **OpenVPN'i kendiniz kurarsınız.** Uygulama resmî OpenVPN Community istemcisinin 2.7 ya da sonraki sürümünü ister: <https://openvpn.net/community-downloads/>. Yükleyicide **OpenVPN Interactive Service** seçili kalmalı. Uygulama OpenVPN'i indirmez, kurmaz. Kurulu değilse ya da eskiyse profilde bir not ve indirme sayfasını açan bir düğme görünür.
- **Uygulama yönetici yetkisi almaz.** Bağdaştırıcıyı, rotaları ve DNS'i SYSTEM olarak çalışan OpenVPN Interactive Service kurar. `openvpn.exe` sizin hesabınızla çalışır. Hizmet, kendi yapılandırma klasörü dışındaki bir yapılandırmayı yalnızca hesabınız **Administrators** ya da **OpenVPN Administrators** grubundaysa açar. Değilse pencerede **OpenVPN için yetki ver** düğmesi görünür: kısa bir açıklamayı onayladıktan sonra tek bir yönetici onayı (UAC) hesabınızı "OpenVPN Administrators" grubuna ekler, grup yoksa oluşturur. Sonrasında onay gerekmez. Bundan sonra hesabınızda çalışan her program onay sorulmadan OpenVPN tüneli kurabilir ve uygulamayı kaldırsanız da üyelik kalır; nasıl geri alınacağı [SECURITY.md](docs/SECURITY.md)'de (İngilizce). Windows yeni üyeliği görmezse oturumu kapatıp yeniden açın.
- **Aynı anda birden çok tünel.** Her tünel kendi bağdaştırıcısını alır (varsayılan olarak OpenVPN'in Data Channel Offload bağdaştırıcısı). Böylece birden çok OpenVPN tüneli, yanlarında IPsec tünelleriyle birlikte aynı anda açık durabilir.
- **Gizli bilgiler.** Yapılandırma (özel anahtar dahil) ve parola Windows Kimlik Bilgisi Yöneticisi'nde saklanır. Bir kayıt yaklaşık 2,5 KB tuttuğu için uzun yapılandırmalar birkaç kayda bölünür. Parola diske yazılmaz: uygulama onu OpenVPN'e OpenVPN'in yerel yönetim (management) bağlantısından verir.
- **Yapılandırma dosyası.** OpenVPN yapılandırmayı dosya olarak ister. Uygulama süzülmüş yapılandırmayı yalnızca sizin hesabınıza ve SYSTEM'e açık `%LOCALAPPDATA%\MultiGate VPN\ovpn\` klasörüne yazar ve OpenVPN okur okumaz, genellikle birkaç saniye içinde siler.
- **Tüneller uygulamadan uzun yaşamaz.** Uygulama kapanınca ya da çökünce tünelleri de iner, macOS'taki gibi. Yalnızca tünelin kendi süreci öldürülürse `openvpn.exe` bir süre açık kalabilir; uygulama bunu fark edince, bir sonraki açılışta ya da bir sonraki OpenVPN tüneli başlarken kapatır.
- **Yanlış parola** yeniden denenmez, bağlantı girişimi biter.

**Denendi:** Windows 11 ARM sanal makinede bir test OpenVPN sunucusuyla: bağlanma, kesme, yanlış parola ve aynı anda iki OpenVPN tüneli. Bu denemeler uygulama penceresi üzerinden yapılmadı.

### Windows'ta henüz yapılmayan ya da denenmeyenler

- uygulamanın Windows arayüzü yalnızca sanal makinede, uzaktan sürülerek denendi; gerçek bir bilgisayarda elle denenmedi,
- Windows'ta OpenVPN üretimdeki bir OpenVPN sunucusunda denenmedi,
- yönetici olmayan bir hesapta bir kerelik grup ekleme denenmedi,
- tünel DNS'i (NRPT kuralları) gerçek bir tünelde denenmedi ve Windows'ta DNS sorusu denemesi yok (yalnız rota denetimi var),
- Windows'ta rota çakışma analizi yok, bu yüzden tam tünel ya da çakışma uyarısı da yok,
- FortiClient'tan profil aktarma yalnızca macOS'ta,
- yükleyiciler kod imzalı değil, x64 yükleyicisi henüz denenmedi.

## Katkı

Hata bildirimlerine ve pull request'lere açığız. Bkz. [CONTRIBUTING.md](CONTRIBUTING.md).

## Lisans

[MIT](LICENSE). openfortivpn (GPLv3), strongSwan (GPLv2 ya da sonrası) ve OpenVPN (GPLv2) ayrı programlardır. Kullanıcı tarafından kurulur, uygulamayla birlikte dağıtılmaz. MultiGate VPN onları yalnızca harici süreç olarak çalıştırır.

## Sorumluluk reddi

MultiGate VPN bağımsız bir açık kaynak projesidir. **Fortinet, Inc. ile bir bağlantısı yoktur, Fortinet tarafından onaylanmamış ve desteklenmemektedir.** Fortinet, FortiGate, FortiClient ve FortiToken, Fortinet, Inc.'in ticari markalarıdır ve burada yalnızca uyumluluğu belirtmek için anılmıştır. OpenVPN, OpenVPN Inc.'in tescilli ticari markasıdır; anılan diğer ürün adları (Cisco AnyConnect, Palo Alto GlobalProtect ve diğerleri) sahiplerine aittir. MultiGate VPN'in bunların hiçbiriyle bağlantısı yoktur.
