<div align="center">

# 🛡️ Centinela CTI

**Suite de herramientas para analistas de ciberinteligencia (CTI) y SOC, con interfaz web.**
Analiza correos, logs, archivos e indicadores, mapea todo a MITRE ATT&CK y genera el informe del caso.

[![CI](https://github.com/rsnzzzz/centinela-cti/actions/workflows/ci.yml/badge.svg)](https://github.com/rsnzzzz/centinela-cti/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![Streamlit](https://img.shields.io/badge/UI-Streamlit-FF4B4B?logo=streamlit&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-red)
![STIX 2.1](https://img.shields.io/badge/export-STIX%202.1-blue)
![Licencia MIT](https://img.shields.io/badge/licencia-MIT-green)

[Funciones](#-funciones) · [Instalación](#-instalación) · [Uso](#-uso) · [Detecciones](#-detecciones-y-attck) · [Arquitectura](#-arquitectura) · [English](#-english-summary)

<img src="docs/img/caso.png" alt="Vista del caso con hallazgos, severidades y tácticas" width="900">

</div>

## ¿Qué es?

Centinela reúne en **una sola aplicación** las tareas que un analista de SOC o CTI repite todos los días durante el triage de un incidente. Cada herramienta funciona por separado, pero todas comparten un **caso**: lo que encuentras se suma con un clic y al final descargas un informe con resumen ejecutivo (BLUF), hallazgos por severidad, mapa ATT&CK, IOCs desactivados y recomendaciones, marcado con **TLP**.

> 💡 Pulsa **«Cargar incidente de ejemplo»** en la página de inicio: se analiza un correo de phishing, logs de SSH, Apache y Windows, un documento con macros y un script de PowerShell, y se abre el informe del caso.

## ✨ Funciones

| Herramienta | Qué hace |
|---|---|
| 🔎 **Extractor de IOCs** | IPv4/IPv6, dominios, URLs, correos, MD5/SHA-1/SHA-256/SHA-512, CVE, técnicas ATT&CK y direcciones Bitcoin (con validación de checksum). Reactiva indicadores desactivados (`hxxp`, `[.]`, `(dot)`, `[@]`), filtra IPs privadas y dominios conocidos. Exporta a JSON, CSV, Markdown y **STIX 2.1**. |
| 🎣 **Analizador de phishing** | Lee el `.eml` original: SPF/DKIM/DMARC, Reply-To y Return-Path distintos, **dominios look-alike** de bancos y marcas que se suplantan en Colombia (Bancolombia, Davivienda, Nequi, DIAN…), homógrafos punycode, enlaces cuyo texto no coincide con el destino, acortadores, adjuntos con doble extensión, macros, **HTML smuggling** y ejecutables disfrazados. Puntuación 0–100 y acciones recomendadas. |
| 📜 **Detección en logs** | **SSH**: fuerza bruta, password spraying y acceso exitoso tras fallos. **Apache/Nginx**: SQLi, XSS, path traversal, inyección de comandos, web shells, Log4Shell, escáneres y enumeración. **Windows (CSV)**: 4625→4624, borrado del registro (1102), cuentas, tareas y servicios nuevos, y líneas de comandos maliciosas (PowerShell `-enc` decodificado, `certutil`, `vssadmin delete shadows`…). Gráfico de actividad por IP y umbrales ajustables. |
| 🐞 **Análisis de archivos** | Hashes, tipo real por *magic bytes*, entropía, discrepancia de extensión, macros VBA, *template injection* en Office, imports sospechosos de PE (con `pefile`), cadenas ASCII/UTF-16, IOCs embebidos y reglas **YARA** opcionales. El archivo **nunca se ejecuta**. |
| 🔑 **Decodificador** | Modo automático que quita capas (Base64 → gzip → PowerShell, hex, URL, entidades HTML), recetas manuales tipo CyberChef, **XOR por fuerza bruta**, decodificación de **JWT** (detecta `alg: none` y expiración) y conversión de marcas de tiempo Unix, FILETIME y WebKit. |
| 🌐 **Reputación OSINT** | Sin clave: **Shodan InternetDB** (puertos, CVE, etiquetas) y **RDAP** (antigüedad del dominio). Con tus claves gratuitas: **VirusTotal**, **AbuseIPDB** y **AlienVault OTX**. Veredicto por indicador. |
| 🧩 **MITRE ATT&CK** | Matriz de las técnicas del caso por táctica, catálogo con búsqueda y capa exportable para **ATT&CK Navigator**. |
| 📄 **Caso e informe** | Informe HTML (listo para imprimir a PDF) y Markdown, bundle STIX, CSV de IOCs, capa Navigator y guardado/apertura del caso en JSON. |

<table>
<tr>
<td><img src="docs/img/phishing.png" alt="Analizador de phishing"></td>
<td><img src="docs/img/logs.png" alt="Detección en logs"></td>
</tr>
<tr>
<td><img src="docs/img/attack.png" alt="Matriz MITRE ATT&CK"></td>
<td><img src="docs/img/informe.png" alt="Informe HTML del caso"></td>
</tr>
<tr>
<td><img src="docs/img/archivos.png" alt="Análisis estático de archivos"></td>
<td><img src="docs/img/decodificador.png" alt="Decodificador"></td>
</tr>
</table>

## 🚀 Instalación

**Windows (la forma más fácil):** instala [Python 3.10+](https://www.python.org/downloads/) marcando *Add to PATH*, descarga el repositorio y haz doble clic en `iniciar.bat`. La primera vez crea el entorno e instala todo; después abre la app en el navegador.

**Linux / macOS:**

```bash
git clone https://github.com/rsnzzzz/centinela-cti.git
cd centinela-cti
./iniciar.sh            # o: pip install -r requirements.txt && streamlit run app.py
```

**Docker:**

```bash
docker build -t centinela-cti .
docker run -p 8501:8501 centinela-cti     # abre http://localhost:8501
```

### Claves de API (opcionales)

Escríbelas en la barra lateral de la app (solo viven en tu sesión) o copia `.env.example` a `.env`. **Nunca se guardan en el repositorio**: `.env` y `secrets.toml` están en `.gitignore`.

| Variable | Dónde conseguirla (gratis) |
|---|---|
| `VT_API_KEY` | virustotal.com → perfil → API key |
| `ABUSEIPDB_API_KEY` | abuseipdb.com → Account → API |
| `OTX_API_KEY` | otx.alienvault.com → Settings |

## 🧭 Uso

### Interfaz web

```bash
streamlit run app.py
```

Cada página tiene un botón **«Probar con datos de ejemplo»**, así que puedes explorar todo sin tener evidencias propias.

### Línea de comandos

Instalando el paquete (`pip install -e .`) obtienes el comando `centinela`:

```bash
centinela iocs boletin.txt --defang            # tabla de IOCs desactivados
centinela iocs boletin.txt -f stix > iocs.json # bundle STIX 2.1
centinela phishing correo.eml                  # código de salida 2 si el riesgo es alto
centinela logs /var/log/auth.log
centinela file adjunto.docm --yara reglas.yar
centinela decode "cG93ZXJzaGVsbCAtbm9wIC13IGhpZGRlbg=="
centinela enrich 91.92.248.10 login-bancolombia.xyz
centinela triage evidencias/* -o informe.html --title "Incidente 2026-12" --analyst "Tu nombre"
```

Los códigos de salida (`0` normal, `2` riesgo alto) permiten usarlo en scripts y pipelines.

### Como librería

```python
from centinela import phishing, logs, report
from centinela.case import Case

case = Case(title="Phishing a contabilidad", tlp="TLP:AMBER")
r = phishing.analyze(open("correo.eml", "rb").read())
case.add_iocs(r.iocs)
for f in r.to_findings():
    case.add_finding(f)
open("informe.html", "w", encoding="utf-8").write(report.to_html(case))
```

## 🎯 Detecciones y ATT&CK

| Detección | Fuente | Técnicas |
|---|---|---|
| Fuerza bruta SSH / Windows | auth.log, 4625 | T1110.001, T1021.004 |
| Password spraying | auth.log, 4625 | T1110.003 |
| Acceso exitoso tras fallos | auth.log, 4624 | T1078, T1110 |
| SQLi, XSS, LFI, inyección de comandos, Log4Shell | access.log | T1190, T1083, T1059.004 |
| Web shell | access.log | T1505.003 |
| Escáner / enumeración de rutas | access.log | T1595.002, T1595.003 |
| Borrado del registro de seguridad | 1102 | T1070.001 |
| Cuenta, tarea programada o servicio nuevo | 4720, 4698, 7045 | T1136.001, T1053.005, T1543.003 |
| PowerShell codificado, descargas, borrado de *shadow copies* | 4688 | T1059.001, T1027, T1105, T1490 |
| Dominio look-alike / suplantación de marca | correo | T1583.001, T1656, T1566 |
| Enlaces y adjuntos maliciosos | correo | T1566.001, T1566.002, T1204.001, T1204.002 |
| Doble extensión / tipo disfrazado | archivo | T1036.007, T1036 |
| Macros, template injection | archivo | T1204.002, T1105 |

## 🏗️ Arquitectura

```
centinela-cti/
├── app.py                  # Interfaz web (Streamlit, navegación por secciones)
├── centinela/              # Núcleo: sin dependencias de interfaz
│   ├── iocs.py             # Extracción, refang/defang y validación
│   ├── phishing.py         # Análisis de .eml
│   ├── logs.py             # Reglas de detección SSH / web / Windows
│   ├── files.py            # Análisis estático (PE, OOXML, scripts, YARA)
│   ├── decoder.py          # Decodificación por capas, XOR, JWT, fechas
│   ├── enrich.py           # Fuentes OSINT (InternetDB, RDAP, VT, AbuseIPDB, OTX)
│   ├── attack.py           # Catálogo ATT&CK y capas de Navigator
│   ├── case.py             # Modelo de caso, hallazgos y severidades
│   ├── export.py           # JSON, CSV, Markdown, STIX 2.1
│   ├── report.py           # Informe HTML / Markdown
│   └── cli.py              # Comando `centinela`
├── ui/                     # Páginas y componentes de la interfaz
├── samples/                # Evidencias de ejemplo (sintéticas)
├── tests/                  # pytest: núcleo, CLI e interfaz (AppTest)
└── .github/workflows/      # CI: ruff + pytest en Python 3.10, 3.12 y 3.13
```

El núcleo no depende de la interfaz: la misma lógica la usan la web, la CLI y las pruebas. Las fuentes en línea se simulan en las pruebas, así que la CI no necesita red ni claves.

```bash
pip install -r requirements.txt pytest ruff
pytest -q          # 59 pruebas
ruff check .
```

## ⚠️ Uso responsable

- Las evidencias de `samples/` son **sintéticas**; las IPs y dominios son ilustrativos.
- Analiza archivos sospechosos en un equipo o máquina virtual de pruebas. Centinela no ejecuta nada, pero descargarlos ya implica riesgo.
- Respeta el TLP de cada informe y la privacidad de los datos de los usuarios.
- Las detecciones son heurísticas de triage: confirma siempre con el contexto y otras fuentes.

## 🗺️ Próximos pasos

- [ ] Reglas Sigma para exportar las detecciones al SIEM
- [ ] Lectura directa de `.evtx` y de `.msg` de Outlook
- [ ] Integración con MISP / OpenCTI
- [ ] Correlación entre IOCs del caso (grafo)

## 🇬🇧 English summary

**Centinela CTI** is an all-in-one toolkit for SOC and threat-intelligence analysts, with a Spanish web UI (Streamlit) and a CLI. It extracts and refangs IOCs (STIX 2.1 export), triages phishing emails (SPF/DKIM/DMARC, look-alike domains, deceptive links, HTML smuggling), detects attacks in SSH, Apache/Nginx and Windows logs, performs static file analysis (PE, Office macros, YARA), decodes layered obfuscation (Base64/gzip/PowerShell `-enc`, XOR brute force, JWT), enriches indicators (Shodan InternetDB, RDAP, VirusTotal, AbuseIPDB, OTX) and builds a case report with MITRE ATT&CK mapping, an ATT&CK Navigator layer and TLP marking. Run it with `streamlit run app.py` or `docker run -p 8501:8501`.

## 👤 Autor

**Miguel José Reyes Sánchez** · Ciberinteligencia y SOC
[GitHub](https://github.com/rsnzzzz) · [LinkedIn](https://www.linkedin.com/in/miguel-reyes-sanchez)

Licencia [MIT](LICENSE).
