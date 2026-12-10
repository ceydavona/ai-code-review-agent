# AI Code Review Agent (Türkçe Özet)

Bir Python dosyasını **çalıştırmadan** güvenlik açısından inceleyen ve sonucu Markdown rapor olarak yazan küçük bir ajan. İsteğe bağlı olarak **yerel** bir yapay zekâ modeli (Ollama) bulguları açıklar. Hiçbir veri bilgisayarından çıkmaz, ücretli API gerekmez.

## Nasıl çalışır?

1. **Ajan** döngüsü "sıradaki adım ne?" diye **beyne** sorar, seçilen aracı çalıştırır ve en fazla 10 adımda durur.
2. **Beyin** yalnızca önceden tanımlı araç listesinden seçim yapabilir. Listede olmayan hiçbir şeyi yaptıramaz.
3. **Araç:** Bandit güvenlik tarayıcısı dosyayı statik olarak inceler. İncelenen kod hiçbir zaman çalıştırılmaz.
4. **Rapor:** Bulgular Markdown olarak yazılır. Dosyanın tam yolu değil sadece adı görünür.
5. **Açıklama (isteğe bağlı, `--explain`):** Yerel model her bulgunun neden riskli olduğunu açıklar.

## Yapay zekâ nasıl kullanılıyor?

Yapay zekâ yalnızca **açıklayıcı** olarak çalışır: plan yapmaz, araç seçmez, kod yazmaz ve **incelenen kodu görmez**. Modele sadece kural numarası, ciddiyet, satır numarası ve bu projede yazılmış kısa bir tanım gider. Böylece incelenen dosyaya gömülmüş kötü niyetli metinler (prompt injection) modele ulaşamaz. Model çıktısı da güvenilmez sayılır: "doğrulanmamış" etiketiyle, kısaltılarak ve kod bloğu içinde gösterilir.

## Neler test edildi?

- 68 otomatik test, projenin kendi kodu Bandit'ten temiz geçiyor.
- Örnek dosyalar ve cevap anahtarı ile ölçüm: beklenen 6 bulgunun 6'sı yakalandı, 1 bilinen boşluk var (`path_traversal.py`, Bandit görmüyor), temiz dosyada yanlış alarm yok.
- Kandırma (prompt injection) saldırıları uçtan uca testle denendi.

## Sınırlılıklar (dürüstçe)

- Yalnızca Python, tek dosya.
- Tek analiz aracı var (Bandit). Veri akışı anlayışı gerektiren açıkları kaçırır.
- Yerel model kodu görmediği için genel konuşur ve **hata yapabilir**. Örneğin MD5 bulgusunu "parola özeti" sorunu gibi anlattı, oysa kodda parola yok. Açıklamalar ipucu olarak okunmalı, kesin bulgu olarak değil.
- Ölçüm seti küçük (5 dosya) ve cevap anahtarını proje sahibi yazdı. Ölçüm düzeneğinin çalıştığını gösterir, Bandit'in genel başarısını değil.
- Test üretme ve kod çalıştırma yok.

## Kurulum ve kullanım (Windows)

```
git clone https://github.com/ceydavona/ai-code-review-agent.git
cd ai-code-review-agent
python -m venv agent_env
agent_env\Scripts\Activate.ps1
pip install -r requirements.txt
python -m src.main examples\vulnerable_demo.py
python -m src.main examples\vulnerable_demo.py --explain
python -m pytest
```

`--explain` için [Ollama](https://ollama.com) kurulu olmalı ve `ollama pull qwen2.5-coder:7b` ile model indirilmiş olmalı. Ollama yoksa rapor yine üretilir, açıklama yerine "kullanılamıyor" notu görünür.

Ayrıntılar için: [README.md](README.md), [SECURITY.md](SECURITY.md), [ROADMAP.md](ROADMAP.md).

