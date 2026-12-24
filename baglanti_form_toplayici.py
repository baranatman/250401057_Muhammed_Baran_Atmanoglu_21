import re
import sys
import os
import json
from datetime import datetime

OGRENCI_NO = "250401057"
ESIK_BAGLANTI = int(OGRENCI_NO[-2:])


def dosya_oku(yol):
    with open(yol, "r", encoding="utf-8", errors="ignore") as f:
        return f.read()


def oznitelik_al(metin, ad):
    kalip = re.search(ad + r'\s*=\s*["\']([^"\']*)["\']', metin, re.IGNORECASE)
    if kalip:
        return kalip.group(1).strip()
    return ""


def baglanti_analiz(href):
    deger = href.strip()
    if deger.lower().startswith("javascript:"):
        return "High", "javascript: semali baglanti XSS vektoru olabilir; girdiyi dogrulayin veya kaldirin."
    if deger.lower().startswith("mailto:"):
        return "Low", "E-posta adresi ifsa ediliyor; spam/sosyal muhendislik riskine karsi iletisim formu tercih edin."
    if deger.lower().startswith("http://"):
        return "Medium", "Baglanti sifresiz HTTP uzerinden; HTTPS surumune yonlendirin."
    if deger.lower().startswith("https://"):
        return "Low", "Dis alan adina baglanti; hedefi dogrulayin (acik yonlendirme/phishing riski)."
    return "Low", "Dahili/goreli baglanti; onemli bir risk tespit edilmedi."


def form_analiz(action, method, parola_var, gizli_token_var):
    a = action.lower()
    m = method.lower()
    dis = a.startswith("http://") or a.startswith("https://")
    if a.startswith("http://") and parola_var:
        return "Critical", "Parola alani sifresiz HTTP uzerinden gonderiliyor; action HTTPS yapilmali."
    if m == "get" and parola_var:
        return "High", "Parola GET ile gonderiliyor ve URL'de/gunluklerde gorunur; method POST + HTTPS kullanin."
    if a.startswith("http://"):
        return "High", "Form verisi sifresiz HTTP uzerinden gonderiliyor; action HTTPS yapilmali."
    if parola_var and not gizli_token_var:
        return "Medium", "Parola formunda CSRF gizli alani yok; anti-CSRF token ekleyin."
    if dis:
        return "Medium", "Form verisi dis alan adina gonderiliyor; hedef adres dogrulanmali."
    if not gizli_token_var:
        return "Medium", "Formda CSRF gizli alani yok; anti-CSRF token ekleyin."
    return "Low", "Belirgin bir risk tespit edilmedi."


def baglantilari_topla(html):
    kalip = re.compile(r'<a\b[^>]*\bhref\s*=\s*["\']([^"\']+)["\'][^>]*>', re.IGNORECASE)
    sonuc = []
    for href in kalip.findall(html):
        seviye, oneri = baglanti_analiz(href)
        sonuc.append({"href": href.strip(), "severity": seviye, "oneri": oneri})
    return sonuc


def formlari_topla(html):
    kalip = re.compile(r'<form\b([^>]*)>(.*?)</form>', re.IGNORECASE | re.DOTALL)
    input_kalip = re.compile(r'<(?:input|textarea|select)\b([^>]*)>', re.IGNORECASE)
    sonuc = []
    for oznitelik, govde in kalip.findall(html):
        action = oznitelik_al(oznitelik, "action")
        method = oznitelik_al(oznitelik, "method")
        if method == "":
            method = "get"
        alanlar = []
        parola_var = False
        gizli_token_var = False
        for ic in input_kalip.findall(govde):
            tip = oznitelik_al(ic, "type")
            ad = oznitelik_al(ic, "name")
            if tip == "":
                tip = "text"
            if tip.lower() == "password":
                parola_var = True
            if tip.lower() == "hidden" and re.search(r'csrf|token|_token', ad, re.IGNORECASE):
                gizli_token_var = True
            alanlar.append({"name": ad, "type": tip})
        seviye, oneri = form_analiz(action, method, parola_var, gizli_token_var)
        sonuc.append({
            "action": action,
            "method": method.lower(),
            "alan_sayisi": len(alanlar),
            "alanlar": alanlar,
            "parola_alani": parola_var,
            "csrf_gizli_alan": gizli_token_var,
            "severity": seviye,
            "oneri": oneri,
        })
    return sonuc


def sayfa_bulgulari(baglantilar):
    bulgular = []
    if len(baglantilar) > ESIK_BAGLANTI:
        bulgular.append({
            "kural": "baglanti_esik_asimi",
            "deger": len(baglantilar),
            "esik": ESIK_BAGLANTI,
            "severity": "Medium",
            "oneri": "Sayfadaki baglanti sayisi ogrenci esigini (" + str(ESIK_BAGLANTI) + ") asti; otomatik uretim/link farming acisindan incelenmeli.",
        })
    return bulgular


def rapor_uret(yol):
    html = dosya_oku(yol)
    baglantilar = baglantilari_topla(html)
    formlar = formlari_topla(html)
    bulgular = sayfa_bulgulari(baglantilar)
    yuksek = [x for x in (baglantilar + formlar) if x["severity"] in ("High", "Critical")]
    return {
        "arac": "Baglanti ve Form Toplayici",
        "ogrenci_no": OGRENCI_NO,
        "esik_baglanti": ESIK_BAGLANTI,
        "kaynak_dosya": os.path.basename(yol),
        "zaman": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "ozet": {
            "toplam_baglanti": len(baglantilar),
            "toplam_form": len(formlar),
            "yuksek_riskli_bulgu": len(yuksek),
        },
        "baglantilar": baglantilar,
        "formlar": formlar,
        "sayfa_bulgulari": bulgular,
    }


def main():
    if len(sys.argv) > 1:
        yol = sys.argv[1]
    else:
        yol = "ornek_sayfa.html"
    if not os.path.exists(yol):
        print("[!] Dosya bulunamadi: " + yol)
        sys.exit(1)
    rapor = rapor_uret(yol)
    cikti = "rapor_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".json"
    with open(cikti, "w", encoding="utf-8") as f:
        json.dump(rapor, f, ensure_ascii=False, indent=4)
    print("[+] Toplam baglanti:", rapor["ozet"]["toplam_baglanti"])
    print("[+] Toplam form    :", rapor["ozet"]["toplam_form"])
    print("[+] Yuksek riskli  :", rapor["ozet"]["yuksek_riskli_bulgu"])
    print("[+] JSON rapor      :", cikti)


if __name__ == "__main__":
    main()
