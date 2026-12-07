# agtarayici — sızma testi keşfi için ağ tarayıcı

[![tests](https://github.com/asungur-sefi/ag-tarayici/actions/workflows/test.yml/badge.svg)](https://github.com/asungur-sefi/ag-tarayici/actions/workflows/test.yml)

*[English](README.md)*

`agtarayici` ağdaki canlı makineleri, açık portları ve servisleri bulur, sonra onlarda **neyin yanlış olduğunu** söyler: her bulgunun bir şiddet derecesi, kısa bir "neden riskli" açıklaması ve "nasıl düzeltilir" önerisi var. Saf Python ile yazıldı (sadece standart kütüphane), kurulacak bir şey yok, yönetici yetkisi gerekmiyor.

Nmap gibi araçların içeride nasıl çalıştığını öğrenmek ve sızma testinin keşif aşamasını pratik etmek için yaptım.

## Amaç

Bir sızma testi uzmanı yeni bir ağda işe başladığında ilk saat şu sorularla geçer:

1. Ağda hangi makineler var?
2. Hangi portlar açık, her birinin arkasında hangi servis çalışıyor?
3. Hangi servisler yanlış yapılandırılmış (parolasız, anonim giriş, eski protokoller)?
4. Unutulmuş ya da ağa hiç açık olmaması gereken ne var?
5. Bulduğum sürümlerin bilinen açıkları var mı?

Bu araç bu soruları tek komutla, şiddete göre sıralı ve her biri düzeltme önerili bir bulgu listesiyle cevaplıyor. Kurulum ve yönetici yetkisi gerekmiyor.

## Uyarı

Bu aracı **yalnızca sahibi olduğunuz veya yazılı izin aldığınız sistemlerde kullanın.** Başkalarının ağını taramak suç olabilir. Özel olmayan (public) IP adresleri `--i-have-permission` eklenmeden reddedilir.

## Kurulum

Python 3.12 veya üstü gerekir. Bağımlılık yok.

```bash
git clone https://github.com/asungur-sefi/ag-tarayici.git
cd ag-tarayici
python -m agtarayici --help
```

Testleri çalıştırmak için:

```bash
python -m unittest discover -s tests
```

## Kullanım

```bash
# tek makine, en yaygın ~110 port
python -m agtarayici 192.168.56.101

# bütün ağ: önce canlı makineleri bul, sonra onları tara
python -m agtarayici 192.168.56.0/24

# 65535 portun hepsi, UDP kontrolleri (SNMP, DNS) ve NVD'den olası CVE'ler
python -m agtarayici 192.168.56.101 --all-ports --udp --cve

# sadece belirli portlar
python -m agtarayici 192.168.56.101 -p 22,80,8000-8100

# eski bir taramayla karşılaştır, o günden beri yeni açılan portları işaretle
python -m agtarayici 192.168.56.101 --compare eski.json -o bugun
```

Her tarama bir tablo yazdırır ve iki rapor kaydeder: `rapor.md` (insanlar için) ve `rapor.json` (betikler ve `--compare` için). Adı `-o` ile değiştirebilirsiniz.

## Örnek: Metasploitable 2

[Metasploitable 2](https://sourceforge.net/projects/metasploitable/) bilerek zafiyetli bırakılmış bir Linux sanal makinesidir. VirtualBox'ta host-only ağda çalıştırıp Kali'den (WSL) taradım:

```bash
python3 -m agtarayici 192.168.56.101 --all-ports --udp --cve --timeout 12 -o lab/ms2
```

Tarama **60 saniye** sürdü. Kısaltılmış çıktı (tam rapor: [`lab/ms2.md`](lab/ms2.md)):

```text
HOST            PORT       STATE  SERVICE     PRODUCT       VERSION
192.168.56.101  21/tcp     open   ftp         vsftpd        2.3.4
192.168.56.101  22/tcp     open   ssh         OpenSSH       4.7p1
192.168.56.101  23/tcp     open   telnet
192.168.56.101  80/tcp     open   http        Apache httpd  2.2.8
192.168.56.101  1524/tcp   open   bindshell
192.168.56.101  2121/tcp   open   ftp         ProFTPD       1.3.1
192.168.56.101  3306/tcp   open   mysql       MySQL         5.0.51a
...             (toplam 30 TCP ve 1 UDP port)

Findings: 5 Critical, 7 High, 6 Medium, 8 Low, 0 Info
[Critical] 192.168.56.101:21 Possible known vulnerabilities in vsftpd 2.3.4
[Critical] 192.168.56.101:1524 Shell prompt without login
[High] 192.168.56.101:21 FTP allows anonymous login
[High] 192.168.56.101:23 Telnet service is open
...
[High] 192.168.56.101:3632 distccd is reachable from the network
[Medium] 192.168.56.101:53 DNS server answers recursive queries
[Low] 192.168.56.101:8180 Default web page is shown ('setup Tomcat successfully')
...
```

Neden `--timeout 12`? 2121'deki ProFTPD selam vermeden önce yaklaşık 10 saniye bekliyor (ters DNS sorgusu yapmaya çalışıyor, lab'da DNS yok). Varsayılan 3 saniyeyle port bulunuyor ama sürümü okunamıyor.

## Kontroller

| ID | Ne arar | Şiddet |
|---|---|---|
| `open-shell` | Banner bir kabuk istemi (`root@host:/#`, `C:\Windows\system32>`), yani bağlanan herkes komut çalıştırabilir. Kontrol sadece banner'ı okur. (Tarayıcı, önce hiçbir şey söylemeyen servislere bir HTTP isteği gönderir; bu yüzden sessiz bir kabuk bulunamaz.) | Critical |
| `redis-noauth` | Redis parolasız `PING`'e cevap veriyor | Critical |
| `docker-api` | Docker API (2375) kimlik doğrulamasız cevap veriyor | Critical |
| `cve-possible` | NVD bu ürün ve sürüm için CVE listeliyor (`--cve`) | CVSS'e göre |
| `ftp-anon` | FTP `anonymous` kullanıcısını kabul ediyor | High |
| `telnet-open` | Telnet açık (parolalar düz metin) | High |
| `snmp-public` | SNMP `public` topluluk adına cevap veriyor (`--udp`) | High |
| `elastic-noauth` | Elasticsearch kimlik doğrulamasız cevap veriyor | High |
| `risky-port` | rexec/rlogin/rsh, distccd → High; SMB, RDP, VNC, NFS, veritabanları → Medium; 8080 gibi geliştirme portları → Info | High / Medium / Info |
| `dns-recursion` | DNS sunucusu herkese açık çözümleyici (`--udp`) | Medium |
| `http-dirlist` | Web sunucusu klasör içeriğini listeliyor (`Index of /`) | Medium |
| `tls-cert` | TLS sertifikası kendinden imzalı, süresi dolmuş veya güvenilmeyen | Medium |
| `tls-old` | Sunucu TLS 1.0 veya 1.1 kabul ediyor (bu bilgisayar eski TLS'i deneyemiyorsa Info) | Medium / Info |
| `new-port` | Port şimdi açık ama eski taramada yoktu (`--compare`) | Medium |
| `http-default` | Apache, nginx, IIS veya Tomcat varsayılan sayfası | Low |
| `http-headers` | Güvenlik başlıkları eksik | Low |
| `version-disclosure` | Banner tam sürümü gösteriyor | Low |

## Nasıl çalışıyor

**Port durumu.** Tarayıcı her port için normal bir TCP bağlantısı açar (`nmap -sT` gibi):

- bağlantı kurulur → **open**
- makine reset (RST) ile cevap verir → **closed**
- zaman aşımına kadar cevap gelmez → **filtered** (bir güvenlik duvarı paketleri düşürüyor)

Birçok port bir thread havuzuyla aynı anda denenir (`concurrent.futures`, varsayılan 100 thread).

**Canlı makineler.** Bir ağ aralığında, yaygın portlardan biri cevap verirse makine canlı sayılır (open *veya* closed — reset de makinenin orada olduğunu kanıtlar). Yerel ağda işletim sisteminin ARP tablosu da okunur, böylece güvenlik duvarı arkasındaki makineler de bulunur.

**Servisler.** Port taramasından sonra tarayıcı her açık servisin ilk söylediğini (banner) okur. Servis bir şey söylemezse bir HTTP isteği gönderir. Düzenli ifadeler banner'ı servis, ürün ve sürüme çevirir, örneğin `SSH-2.0-OpenSSH_4.7p1` → `ssh`, `OpenSSH`, `4.7p1`.

**OS tahmini.** Önce banner'daki kelimelere bakılır (`Ubuntu`, `Microsoft`...). Yoksa ping TTL değeri kullanılır: Linux 64'ten, Windows 128'den başlar.

**CVE'ler neden sadece "olası".** Sürüm numarası kanıt değildir. Linux dağıtımları bir açığı çoğu zaman sürüm numarasını değiştirmeden kapatır (*backport*), yani yamalı bir Debian'daki OpenSSH 4.7p1 güvenli olabilir. NVD'de isimle eşleştirme de yanılabilir (bkz. Sınırlamalar). Bu yüzden rapor "olası" der ve üreticinin notlarını kontrol etmenizi ister. NVD API anahtarı olmadan 30 saniyede sadece 5 isteğe izin verdiği için sonuçlar `~/.agtarayici_cache.json` içinde 7 gün saklanır.

## Nmap ile karşılaştırma

Aynı hedef, aynı gün, ikisi de Kali'den. Nmap: `nmap -sT -p- -sV -sC -T4` ([`lab/nmap-ms2.nmap`](lab/nmap-ms2.nmap)).

| | agtarayici | Nmap `-sV -sC` |
|---|---|---|
| Süre (tüm portlar) | 60 sn (`--udp --cve` ile) | 189 sn |
| Bulunan açık TCP port | 30 | 30 |
| UDP | sadece 53 (DNS), tasarım gereği | bu taramada yok (`-sU` ayrı) |
| Bulunan sürüm | 5 (vsftpd, OpenSSH, Apache, ProFTPD, MySQL) | neredeyse her port (Samba, BIND, UnrealIRCd, PostgreSQL, distccd...) |
| 1524'teki bind shell | Critical bulgu | servis adı olarak "Metasploitable root shell" |
| Anonim FTP | High bulgu | `ftp-anon` betik çıktısı |
| Şiddet + neden + düzeltme | her bulguda var | yok, ham betik çıktısı |
| Olası CVE'ler | var (`--cve`) | yok (`vulners` betiği gerekir) |
| SMB ayrıntıları, imzalama, sertifikalar | yok | var (`smb-os-discovery`, `smb-security-mode`, `ssl-cert`) |

**Özet:** Nmap çok daha fazla servis ve protokol tanıyor. Sürüm tespiti için büyük bir sorgu ve kalıp veritabanı kullanıyor; bu araç sadece banner okuyor. Bu araç burada daha hızlı ve sonuçları düzeltme önerileriyle sıralı bir bulgu listesine çeviriyor; sızma testi raporunun ihtiyaç duyduğu kısım bu. Gerçek işte ikisini birlikte kullanırdım: derinlik için Nmap, hızlı ve okunaklı ilk bakış için bu araç.

## Sonuç: hedefe ulaştı mı?

Her hedefi Metasploitable 2'de denedim. Kanıtlar [`lab/ms2.md`](lab/ms2.md) ve [`lab/nmap-ms2.nmap`](lab/nmap-ms2.nmap) içinde.

| Hedef | Kanıt (Metasploitable 2) | Durum |
|---|---|---|
| Canlı makineleri bul | `/24` taraması 254 adresten 2 canlı makine buldu | ✅ |
| Açık portları bul | 30 TCP port, Nmap ile aynı sayı | ✅ |
| Yanlış yapılandırmaları açıkla | 26 bulgu, her birinde "neden riskli" ve "nasıl düzeltilir" var (bind shell, anonim FTP, r-servisleri...) | ✅ |
| Unutulmuş servisleri bul | distcc, telnet, Tomcat varsayılan sayfası; `--compare` son taramadan beri yeni açılan portları işaretliyor | ✅ |
| Bilinen açıklar | vsftpd 2.3.4 arka kapısını (CVE-2011-2523) buldu, ama sadece "olası" olarak: sürüm numarası kanıt değil | ✅ (sınırlı) |
| Sürümleri bul | 30 servisten 5'inin sürümü; Nmap neredeyse hepsini buluyor | ⚠️ kısmen |
| İşletim sistemini tahmin et | "Linux (Ubuntu)", doğru | ✅ (tahmin) |
| Kurulum ve yönetici yetkisi yok | sadece standart kütüphane; 91 test Windows'ta ve Linux'ta geçiyor | ✅ |

Eksik kaldığı yer: sürüm tespiti. Nmap'in yerini tutmuyor; onu Nmap'in yanında hızlı bir ilk bakış için kullanıyorum.

## Sınırlamalar

- **SYN tarama ve gerçek OS parmak izi yok.** Bunlar ham paket ve yönetici yetkisi ister (Windows'ta Npcap). Her yerde çalışsın diye düz TCP bağlantısını seçtim.
- **Sürüm tespiti sadece banner'dan.** Önce istemcinin konuşmasını bekleyen servisler (SMB, PostgreSQL, VNC, RPC) port numarasından bir servis adı alır ama sürüm alamaz.
- **UDP sınırlı:** sadece SNMP (161) ve DNS (53). UDP'de el sıkışma olmadığı için sadece cevaplar raporlanır; sessizlik "kapalı" demek değildir.
- **Yavaş banner'lar kaçabilir.** `--timeout` değerini artırın (ProFTPD örneğine bakın).
- **İsimle CVE eşleştirme** başka bir üreticinin aynı adlı ürününün CVE'lerini ya da kullanılmayan bir özelliğin CVE'lerini getirebilir (örneğin vsftpd 2.3.4, bir TLS sorunu olan CVE-2021-3618 ile de eşleşti). Bunları sonuç değil, ipucu olarak okuyun.
- **Windows'ta UDP:** test makinemde Windows, VirtualBox host-only ağından gelen UDP cevaplarını düşürdü (Windows'un kendi `nslookup`'ı da başarısız oldu), WSL'deki Kali ise aldı. `--udp` Windows'ta bir şey bulmazsa Linux'tan deneyin.
- MongoDB parolasız erişim kontrolü yok (27017 sadece riskli port olarak işaretlenir); SMBv1 ve parola deneme kontrolleri de yok. Exploit yok, bilerek.

## Bu projede öğrendiklerim

- **"Hayır" da bir cevaptır.** Kapalı bir port reset (RST) gönderir. Yani hiç açık portu olmayan bir makine bile orada olduğunu belli eder. Tarayıcı canlı makineleri böyle buluyor. Hiçbir şey söylemeyen tek durum sessizlik (filtered).
- **Windows ve Linux farklı davranıyor.** Windows'ta reddedilen bir bağlantı yaklaşık 2 saniye sürüyor, çünkü Windows tekrar deniyor. 1 saniyelik timeout ile bütün kapalı portlar "filtered" görünüyordu. Bunu testleri iki sistemde de çalıştırdığım için fark ettim.
- **Bazı servisler önce konuşur, bazıları bekler.** FTP, SSH ve MySQL bağlanır bağlanmaz adını ve sürümünü söylüyor. SMB ve PostgreSQL önce senin konuşmanı bekliyor, bu yüzden onlarda banner yetmiyor. Nmap'in neden özel sorgular gönderdiğini şimdi anlıyorum. ProFTPD selam vermeden önce 10 saniye bekledi, çünkü lab'ımda hiç çalışmayan bir DNS sorgusu deniyordu.
- **Sürüm numarası açık demek değil.** Linux dağıtımları bir hatayı çoğu zaman eski sürüm numarasını koruyarak kapatıyor. NVD de isimden yanlış ürünü eşleştirebiliyor. Yani CVE listesi bir sonuç değil, kontrol edilecek ipuçları listesi.
- **UDP zor.** El sıkışma yok, bu yüzden cevap gelmemesi "kapalı" da olabilir "kayboldu" da. Benim makinemde Windows lab'dan gelen UDP cevaplarını düşürdü bile, Kali ise aldı.
- **Geçen test her zaman doğru değil.** FTP testlerimden biri tesadüfen geçiyordu: ikinci bir hata asıl hatayı saklıyordu. O günden beri önce testin kırmızı olduğunu görüyorum, sonra yeşil yapıyorum.
- **Önce izin.** Başkalarının ağını taramak suç olabilir, bu yüzden araç izniniz olduğunu söylemedikçe public adresleri taramıyor.

## Lisans

[MIT](LICENSE)
