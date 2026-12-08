# Project Lore denetim düzeltmeleri

**8 Aralık 2026 UTC**

Başlangıç: `main`, `e8ab5a0101e3526c4782a4a1c40237e7ea1531d1`.
Kapsam: `Project-Lore-Denetim-Raporu.md` dosyasındaki kaynak kodu ve bağımlılık
bulgularının düzeltilmesi. Derleme, Rust/Go testleri, CI ve dağıtım çalıştırılmadı.

**Durum:** Kod yamaları uygulandı. Yayımlanacak ikili/imajın çalışma zamanı
doğrulaması ve üretim performans ölçümleri açık kalıyor. Bağımlılık taramasının
temiz olması uygulamanın bütünü için güvenlik garantisi değildir.

## Uygulanan düzeltmeler

| Bulgu | Değişiklik | Doğrulama sınırı |
|---|---|---|
| MCP bağımlılığındaki güvenlik eşleşmeleri | `rmcp` 3.5.1 → **3.9.0**, manifestte tam sürüm | Kilit çözümlemesi, yeni paket kaynaklarında kullanılan API imzaları ve RustSec taraması kontrol edildi. MCP bağlantı/araç çağrısı çalışma zamanı testi yapılmadı. |
| JSON ayrıştırıcı eşleşmeleri | `serde_json` 1.0.154 → **1.0.157**, manifest minimumu da yükseltildi | Kilit ve güvenlik duyurusu kontrolü yapıldı; HTTP sınırlarında canlı deneme yapılmadı. |
| Curve25519 aritmetik duyurusu | Geçişli `curve25519-dalek` **5.1.0** sürümüne kilitlendi | Duyuru eşleşmesi kapandı. Solana ve SSH imza uyumluluğu çalıştırılmadı. |
| Restore sonrası eski oturumlar | Bütün admin oturumları, bekleyen girişler ve WebAuthn challenge'ları iptal ediliyor. Yerleşik admin/viewer hesapları da kapsanıyor. | Aynı kullanıcı ID/ad/izinlerini koruyan fakat parola veya MFA durumu değişen geri yüklemeyi kapsayan regresyon testleri eklendi; çalıştırılmadı. |
| Restore sırasında gecikmiş giriş sonucu | İstek başlangıcındaki kimlik doğrulama nesli, oturum/pending/challenge yayımlanırken ve reauth rotasyonunda tekrar denetleniyor. Restore önceki neslin kanıtlarını geçersiz kılıyor. | Gecikmiş sonuçların reddi ve yeni neslin kabulü için Rust testleri eklendi; çalıştırılmadı. Bu mekanizma genel olarak bütün başlamış admin işlemlerini geri almaz. |
| Yedekten eski OAuth yetkisinin geri gelmesi | Geçici veritabanında grant'ler ve erişim/yenileme token'ları iptal işaretleniyor; yetkilendirme kodları siliniyor. Bellekteki eski consent istekleri temizleniyor. | SQL politikası ve regresyon testleri eklendi. İstemcilerin restore sonrası yeniden yetkilendirilmesi gerekir. |
| HTTP isteği kapanınca restore kilidinin erken bırakılması | İşin sahip olduğu kilit, geçici dosya, veritabanı işi, güvenlik durumu temizliği, tarayıcı politikası yenilemesi ve sonuç kaydı aynı blocking işte kalıyor. | Gerçek SQLite yüklemesinden sonra bekleyicisi bırakılan iş için hedefli regresyon testi eklendi; çalıştırılmadı. Süreç zorla kapatılırsa işin tamamlanması garanti edilmez. |
| Canlı veritabanı değiştikten sonra migration hatası | Migration, FTS yeniden oluşturma, bütünlük/ilişki kontrolleri ve satır sayımı önce geçici veritabanında tamamlanıyor. Canlı bağlantıda migration yapılmıyor. | Eski şema ve bozuk staging verisi için kaynak testleri var. Gerçek dolu disk ve güç kesintisi denemesi yapılmadı. |
| Kurulum/geri dönüş tutarlılığı | Güvenlik kopyası, kurulum, doğrulama ve gerektiğinde geri dönüş aynı bakım ve bağlantı kilitlerinde. Bağımsız arama okuyucuları da bu sınırı izliyor. Güvenlik kopyası ve dizin kaydı fsync ediliyor. | Doğrulama hatası için mevcut test, eski verinin geri geldiğini denetleyecek şekilde güncellendi. Kurtarma da başarısızsa hata güvenlik kopyasını adlandırır; işletmen müdahalesi gerekir. |
| Semantik aramanın yazma bağlantısını tutması | Disk veritabanında salt okunur WAL snapshot'ı kullanılıyor. Model, FTS adayları, vektörler ve sonuç kayıtları aynı görüntüden geliyor. Skorlama yazma mutex'ini tutmuyor. | Küçük SQLite eşzamanlı okuma/yazma kontrolü geçti; gerçek sunucu p95/p99 ölçülmedi. Bellek veritabanlarında eski kilitleme davranışı korunuyor. |
| Bütün semantik adayların sıralanması | Yalnız en iyi **40** semantik aday ve sonuç havuzunun benzerlik değerleri tutuluyor. Eşit skorların kararlı sırası korunuyor. | Sentetik sıralama karşılaştırmaları geçti; Rust regresyonları çalıştırılmadı. |
| Dosya metin aramasında embedding BLOB yükleme | Metin yolunda embedding sütunu sorgulanmıyor. Envanter satır satır okunuyor ve yalnız gereken en iyi sonuçlar tutuluyor. | Son sürüm/proje/Unicode/substring eşdeğerliği sentetik örneklerde kontrol edildi. Yeni bir metin indeksi eklenmedi; mevcut eşleşme sözleşmesi korundu. |
| Grafikte aynı çift hesabının tekrarı | Model, parametreler, düğümler, aktivite ve vektör içeriğine bağlı tek kayıtlı önbellek. Ayrı mutex eşzamanlı aynı hesapları birleştiriyor. | Restore, model değişimi, içerik değişimi ve eşzamanlı hesap için testler eklendi; çalıştırılmadı. CPU ve gecikme kazanımı ölçülmedi. |
| Büyük JSON yedeklerinin kaynak kullanımı | Import **64 MiB**, 30 saniye boşta kalma ve 5 dakika toplam yükleme sınırına sahip. Kota gövde okunmadan alınıyor. Girdi diske yazılıp blocking işte ayrıştırılıyor. Export diske serileştirilip küçük tamponlarla gönderiliyor. | İkinci tam JSON bayt tamponu kaldırıldı. `Db::export()` hâlâ tek bir `Backup` nesnesini bellekte kurar; bütün export işlemi sabit bellekli değildir. Büyük veriler için SQLite yedeği kullanılmalıdır. |
| Sınırsız süre açık kalabilen SQLite yüklemesi | **2 GiB**, 30 saniye boşta kalma, 15 dakika toplam yükleme sınırı | Terk edilen yükleme temizliği korunuyor. Büyük dosya ve ağ hızı ölçümü yapılmadı. |
| Sağlıklı SSE ile gereksiz polling | Oturum kontrolü 30 saniyede sürerken sağlıklı akışta veri uzlaştırması 5 dakikaya çekildi. Kopma/sessizlikte 30 saniye fallback, yeniden bağlantı/görünürlükte hemen uzlaştırma | 10 JavaScript davranış testi geçti. Sunucu ayrıca her olaydan önce ve boşta beklerken oturum/izin geçerliliğini kontrol ederek eski akışı kapatıyor. |

Kod: [admin](../src/admin.rs), [kimlik doğrulama](../src/admin/security.rs),
[ikinci faktörler](../src/admin/factors.rs), [veritabanı](../src/db.rs),
[OAuth](../src/oauth.rs), [arayüz](../assets/admin.js),
[bağımlılıklar](../Cargo.toml), [kilit](../Cargo.lock).

## Tamamlanan derlemesiz kontroller

- `cargo metadata --locked --format-version 1 --filter-platform x86_64-unknown-linux-gnu`:
  bağımlılık çözümlemesi başarılı; 508 etkin paket/düğüm.
- `cargo-audit 0.23.0`: 569 kilit kaydında **0 güvenlik açığı eşleşmesi**, **3 bakım
  uyarısı**. RustSec veri sürümü:
  `35cac1c5054654c38bccc4e77818412dd03f1f3d`, 1.629 duyuru.
- Go'nun resmî duyuru indeksine karşı `go.mod` içindeki 27 modül ve kullanılan
  Go 1.27.4 sürümü karşılaştırıldı; sürüm düzeyinde açık eşleşme bulunmadı.
  Bu kontrol `govulncheck` çağrı analizi veya imaj taraması değildir.
- `node --test tests/admin-live.test.cjs`: **10/10**. Testler üretimde kullanılan
  JavaScript denetleyicisini izole HTTP/EventSource yüzeyleriyle çalıştırır.
- Hedefli SQLite kontrollerinde 30 sıralama eşdeğerliği senaryosu; 2.000 dosya
  satırında 15 son sürüm/proje/Unicode sorgu karşılaştırması; WAL snapshot ve
  eşzamanlı yazma davranışı geçti. Bunlar Rust uygulamasının uçtan uca testleri
  değildir ve üretim hızlanması göstermez.
- Değişen Rust kaynakları `rustfmt` ile ayrıştırıldı ve değiştirilen alanlar
  biçimlendirildi. Mevcut güvenlik testi açıklamalarını taşıyan ilgisiz biçim
  değişiklikleri korunmadı. Admin JavaScript sözdizimi kontrolü ve
  `git diff --check` uygulandı.

## Açık kalan bakım ve yayın doğrulamaları

`chrono`, `paste` ve `pin-utils` için duyurular bakım durumuyla ilgilidir; bu
duyurularda düzeltme sağlayan yeni bir sürüm bulunmuyor. Geçişli yollar:

| Paket | Üst bağımlılıklar |
|---|---|
| `chrono` | `async-imap`, `rmcp`, `schemars`; kilitte ayrıca `russh-util` |
| `paste` | `fastembed → tokenizers` ve `fastembed → image → ravif → rav1e` |
| `pin-utils` | `async-imap` |

Kaynaklar: [RustSec verisi](https://github.com/rustsec/advisory-db/tree/35cac1c5054654c38bccc4e77818412dd03f1f3d),
[rmcp](https://rustsec.org/advisories/RUSTSEC-2026-0461.html),
[serde_json](https://rustsec.org/advisories/RUSTSEC-2026-0650.html),
[curve25519-dalek](https://rustsec.org/advisories/RUSTSEC-2026-0620.html),
[chrono](https://rustsec.org/advisories/RUSTSEC-2026-0543.html),
[paste](https://rustsec.org/advisories/RUSTSEC-2024-0436.html),
[pin-utils](https://rustsec.org/advisories/RUSTSEC-2026-0441.html),
[Go duyuru verisi](https://vuln.go.dev/).

Yayın öncesinde Rust/Go derlemesi ve eklenen regresyon testleri; MCP protokolü,
Solana/SSH imzaları, gerçek restore/iptal/geri dönüş senaryoları; dağıtılacak
imajların digest üzerinden taranması ve kodla eşleştirilmesi gerekir. Üretim
proxy sınırları, ajan ağı, kasa/entegrasyon yetkileri ile gerçek veri üzerinde
p95/p99, CPU ve RSS ölçümleri bu değişiklikle doğrulanmış sayılmaz. Unicode
substring davranışını koruyan dosya metin indeksi ve daha büyük veri için
indeksli vektör araması ayrı ölçüm/tasarım işidir.
