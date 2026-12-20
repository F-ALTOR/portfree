# portfree

"Address already in use" hatası alınca hangi sürecin portu tuttuğunu
bulup (ve istenirse kapattırıp) işlemi tek komutla halletmek için yazıldı.

Bağımlılık yok. Sadece standart kütüphane + işletim sisteminin kendi
araçları (netstat/tasklist, lsof). Tek dosya, kopyala çalıştır.

## kullanım

    python portfree.py              # tüm dinlenen tcp portlarını listele
    python portfree.py 8080         # 8080'i kim tutuyor?
    python portfree.py 8080 -k      # tutan süreci kapat (onaylı)
    python portfree.py 8080 -k -y   # onay sorma, direkt kapat
    python portfree.py 8080 --json  # betiklerde kullanmak için json çıktı

tüm portları listeleme:

    > python portfree.py
    PORT   PID     PROCESS              ADDRESS
    135    1148    svchost.exe          0.0.0.0:135
    445    4       System               0.0.0.0:445
    3000   19384   node.exe             127.0.0.1:3000
    5173   8116    python.exe           *:5173

port sorgulama ve kapatma:

    > python portfree.py 3000 -k
    Port 3000 is used by PID 19384 (node.exe) on 127.0.0.1:3000
    Kill 1 process(es) on port 3000? [y/N] y
    [ok ] node.exe - terminated pid 19384
    Port 3000 is free now.

## nasıl çalışıyor

- windows: `netstat -ano -p tcp` ile dinleyen soketler, `tasklist` ile
  pid→isim eşlemesi. Kapatma `taskkill /F`.
- linux/macos: `lsof -nP -iTCP -sTCP:LISTEN`. Kapatma SIGTERM, süreç
  0.4 sn içinde ölmezse SIGKILL.

"LISTENING" gibi yerelle değişebilen metinlere güvenmek yerine yabancı
adreste port 0 olan soketleri dinleyici sayıyor, bu yüzden farklı dil/
bölge ayarlı makinelerde de doğru sonuç veriyor.

## notlar

- başka bir kullanıcının sürecini kapatamazsan izin hatası verir;
  windows'ta yönetici olarak çalıştırmak gerekebilir.
- `-k` her zaman önce onay ister; `-y` sadece emin olduğunda kullan.

## lisans

MIT