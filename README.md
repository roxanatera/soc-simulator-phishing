# 🛡️ Práctica SOC Analyst — "Introduction to Phishing" (TryHackMe SOC Simulator)

> Documento de estudio: qué es un SOC, qué hace un analista SOC y análisis de un caso práctico real de triaje de alertas de **phishing**, paso a paso y con capturas de pantalla.

---

## 📑 Índice

1. [¿Qué es un SOC?](#-qué-es-un-soc)
2. [¿En qué consiste el trabajo de un SOC Analyst?](#-en-qué-consiste-el-trabajo-de-un-soc-analyst)
3. [Herramientas usadas en esta práctica](#-herramientas-usadas-en-esta-práctica)
4. [El caso práctico paso a paso (con capturas)](#-el-caso-práctico-paso-a-paso)
5. [Lecciones aprendidas](#-lecciones-aprendidas)
6. [Glosario rápido](#-glosario-rápido)
7. [Ideas para ampliar este documento](#-ideas-para-ampliar-este-documento)

---

## 🏢 ¿Qué es un SOC?

Un **SOC** (*Security Operations Center* — Centro de Operaciones de Seguridad) es el equipo y la instalación centralizada que una organización usa para **vigilar, detectar, analizar y responder** a incidentes de ciberseguridad de forma continua, 24/7.

Su misión es simple de decir y difícil de hacer: **detectar lo malicioso antes de que cause daño** y responder cuando ya lo está causando.

Un SOC típico trabaja en niveles (tiers):

| Nivel | Función |
|-------|---------|
| **Tier 1 — Triage** | Vigila la cola de alertas, las prioriza por severidad y hace la primera investigación (descartar falsos positivos). |
| **Tier 2 — Investigación** | Profundiza en las alertas escaladas, correlaciona eventos y contiene incidentes. |
| **Tier 3 — Hunting / IR** | Búsqueda proactiva de amenazas (threat hunting) y respuesta forense a incidentes graves. |

---

## 👤 ¿En qué consiste el trabajo de un SOC Analyst?

El analista SOC (normalmente Tier 1 para empezar) trabaja **dentro del SOC** y su día a día consiste en:

- 🖥️ **Monitorizar constantemente la infraestructura** de la organización.
- 📊 Analizar **patrones de tráfico** de red y **registros (logs)** de todo tipo de fuentes.
- 🚨 Trabajar con las alertas generadas por las herramientas del SOC: **SIEM, IDS, IPS, XDR**, firewalls, pasarelas de correo, EDRs, etc.
- 🧪 Hacer **triage** de cada alerta: investigarla, decidir si es un **true positive** (real) o un **false positive** (falsa alarma) y cerrarla con la justificación documentada.
- ⬆️ **Escalar** al Tier 2/3 los incidentes que lo requieran, según su **severidad**.

### Alertas más comunes que recibe un analista

| Tipo de alerta | Ejemplo |
|----------------|---------|
| 🎣 **Phishing** | Correos con enlaces o adjuntos maliciosos (la más frecuente en el día a día). |
| 🔑 **Accesos no autorizados** | Intentos de inicio de sesión fallidos, logins desde ubicaciones imposibles. |
| ☠️ **Actividad maliciosa en endpoints** | Ejecución de malware, procesos sospechosos en un equipo. |
| 🌐 **Tráfico anómalo de red** | Conexiones a dominios/IPs maliciosos, exfiltración de datos, tráfico fuera de horario. |

### 📋 Las 5 preguntas clave antes de tratar una alerta

Para **cada alerta** el analista debe responder:

1. **¿Quién ha enviado el correo / generado el evento?** (remitente, IP de origen)
2. **¿A quién se ha enviado?** (destinatario(s): ¿uno o toda la empresa?)
3. **¿Cuándo se ha enviado?** (timestamp exacto — es lo que permite correlacionar en el SIEM)
4. **¿Qué es lo que ha pasado?** (¿se hizo clic?, ¿el firewall bloqueó?, ¿llegó a ejecutarse algo?)
5. **¿Por qué está saltando esta alerta?** (qué regla la disparó y si tiene sentido)

Con eso se **trata la alerta según su severidad** (Low / Medium / High / Critical): una *High* de firewall puede exigir acción inmediata; una *Medium* de phishing permite una investigación más reposada… pero nunca se ignora.

---

## 🧰 Herramientas usadas en esta práctica

| Herramienta | Papel en el SOC |
|-------------|-----------------|
| **TryHackMe SOC Simulator** | Entorno simulado de un SOC real (cola de alertas, SIEM, informes de caso). |
| **Splunk Enterprise (SIEM)** | Centraliza y busca en los logs de todas las fuentes (email, firewall, endpoints). |
| **VirusTotal** | Agrega el veredicto de **~90+ motores/vendors de seguridad** sobre URLs, dominios, IPs y ficheros. *Solo nos da información de lo que ya conocen los antivirus*: si nadie lo ha visto antes, puede salir limpio igualmente. |
| **urlscan.io** | Escanea una URL de forma segura y te muestra qué carga realmente (redirecciones, recursos, captura de pantalla) sin abrir el enlace. |
| **AbuseIPDB** | Base de datos colaborativa para comprobar si una **IP** ha sido reportada por actividad abusiva. |

> 💡 **Regla de oro del analista**: nunca confíes en una sola fuente. Cruza SIEM + VirusTotal + urlscan + AbuseIPDB antes de decidir si una alerta es TP o FP.

---

## 🔍 El caso práctico paso a paso

Escenario: **"Introduction to Phishing"**. Nosotros somos el analista Tier 1. La empresa recibe un correo que suplanta a *Microsoft* e incluye un enlace acortado `bit.ly`. Vamos a investigarlo.

### 1️⃣ Vista general: el Dashboard

El **Dashboard** resume el estado del turno: alertas totales, cerradas, y cuántas se cerraron como *True Positive* o *False Positive*.

![Dashboard del SOC Simulator](img/03-dashboard.png)

En nuestro escenario: **5 alertas** (3 de Phishing, 1 de Firewall) y 1 ya cerrada. La cola abierta ordenada por severidad marca la prioridad de trabajo.

### 2️⃣ La cola de alertas (Alert queue)

La **Alert queue** es la "bandeja de entrada" del analista. Cada alerta tiene **ID, regla que la disparó, severidad, tipo, fecha y estado** (*Awaiting action* / *Closed*). Se analiza primero la más severa.

![Lista de la cola de alertas](img/02-alert-queue-lista.png)

Vemos:
- **8816** — *Access to Blacklisted External URL Blocked by Firewall* — **High** 🔴 (prioritaria)
- **8817, 8818** — *Inbound Email Containing Suspicious External Link* — **Medium** 🟠 (phishing)
- **8814, 8815** — antiguas, una ya cerrada.

### 3️⃣ Anatomía de una alerta de phishing (8817/8818)

Al expandir una alerta de phishing vemos los metadatos del correo. Aquí es donde respondemos las **5 preguntas clave**:

![Detalle de la alerta 8817 en la cola](img/01-alert-queue-detalle-8817.png)

- **Remitente:** `no-reply@m1crosoftsupport.co` 🚨 (typosquatting: *"m1crosoft"* con un **1** en vez de Microsoft)
- **Destinatario:** `c.allen@thetrydaily.thm`
- **Asunto:** *"Unusual Sign-In Activity on Your Microsoft Account"* (urgencia falsa clásica)
- **Timestamp:** `11/10/2026 06:22:21`
- **Cuerpo:** falso aviso de login desde **Lagos, Nigeria**, IP `102.89.222.143`, con un enlace para "asegurar la cuenta".

### 4️⃣ La alerta de firewall (8816): alguien hizo clic

La alerta **High** nos dice algo importante: un usuario de la red interna **intentó acceder** al enlace del correo y el firewall lo bloqueó.

![Detalle de la alerta 8816 - firewall](img/04-alerta-8816-firewall.png)

Datos clave:
- **SourceIP:** `10.20.2.17` (máquina interna) → **DestinationIP:** `67.199.248.11` (bit.ly)
- **URL:** `http://bit.ly/3sHkX3da12340` — un **acortador**, que oculta el destino real.
- **Action:** `blocked` — el firewall actuó bien, pero hay que verificar que nadie llegó al destino.

> 🎣 Los acortadores (`bit.ly`) son el pan de cada día del phishing: esconden la URL final y evaden filtros.

### 5️⃣ Investigación del enlace en VirusTotal

Pegamos la URL en **VirusTotal**:

![Búsqueda de la URL en VirusTotal](img/05-virustotal-busqueda.png)

Resultado: **4/93 detecciones** — pocos antivirus lo marcan, pero alguno ya lo conoce.

![Informe de VirusTotal antes de re-analizar](img/06-virustotal-antes-reanalyze.png)

Detalle importante del flujo de trabajo: el informe era del análisis de hace **10 horas**. Como el sitio puede cambiar en horas, pulsamos **Reanalyze** para forzar un escaneo fresco:

![Informe tras re-analizar, hace 5 minutos](img/07-virustotal-reanalyze.png)

> ⏱️ **Lección**: en ciberseguridad la **frescura** de la información importa. Un informe de hace 10 horas puede estar desactualizado; siempre re-analiza lo sospechoso.

### 6️⃣ Investigación del enlace en urlscan.io

**urlscan.io** visita la URL por nosotros (en sandbox) y nos enseña qué hay detrás:

![Búsqueda del enlace en urlscan.io](img/08-urlscan-busqueda.png)

Vemos el dominio `bit.ly` con muchos veredictos maliciosos *históricos del dominio* (normal: cualquiera puede acortar enlaces malos), y los **escaneos recientes de ESTA url concreta**.

Las transacciones HTTP muestran la **cadena de redirección** y los recursos que carga:

![Transacciones HTTP en urlscan.io](img/09-urlscan-http-transactions.png)

Y la captura de pantalla del destino lo confirma:

![Bitly suspendido - captura de urlscan.io](img/10-urlscan-bitly-suspendido.png)

> 🚫 *"This URL is no longer available because it was created by a **suspended account**"* — Bitly **suspendió la cuenta** que creó el enlace por violar su política de uso aceptable. Confirmación fuerte de que el enlace era malicioso.

### 7️⃣ Correlación en el SIEM (Splunk): ¿alguien llegó a la URL?

Con la URL como IOC, buscamos en **Splunk** si algún equipo de la red intentó conectar:

```spl
URL="http://bit.ly/3sHkX3da12340"
```

![Búsqueda de la URL en Splunk](img/11-splunk-busqueda-url.png)

**1 evento**: el log del firewall a las `06:21:17` con `Action: blocked` desde `10.20.2.17`. Encaja exactamente con la alerta 8816 → el intento fue **bloqueado, sin éxito**.

### 8️⃣ Verificación del remitente en Splunk

Ahora el correo: buscamos por el remitente para saber **a cuánta gente le llegó**:

```spl
sender="no-reply@m1crosoftsupport.co"
```

![Búsqueda por remitente en Splunk](img/14-splunk-busqueda-sender.png)

**Solo 1 evento** → el correo fue **dirigido a un único destinatario** (`c.allen`): es un ataque de **spear phishing dirigido**, no una campaña masiva. Dato importante para el informe.

### 9️⃣ Comprobando el dominio del remitente

Buscamos `m1crosoftsupport.co` en varias fuentes:

**AbuseIPDB** ni siquiera puede resolver el dominio:

![AbuseIPDB no resuelve el dominio](img/15-abuseipdb.png)

**urlscan.io**: 0 resultados — nadie ha escaneado ese dominio:

![urlscan sin resultados para el dominio](img/16-urlscan-dominio-sin-resultados.png)

**VirusTotal**: 0/92 detecciones, *"No security vendors flagged this domain as malicious"*… pero ojo al **Community Score: -2** (la comunidad lo ha votado negativamente):

![Informe de VirusTotal del dominio](img/17-virustotal-dominio.png)

Y en la pestaña **Details**, Google ya indexa artículos que documentan ese dominio en campañas de phishing contra Microsoft:

![Detalles de VirusTotal: resultados de Google](img/18-virustotal-dominio-detalles.png)

> 🎭 **Lección clave**: *"0 detecciones" no significa "seguro"*. Los dominios de phishing son **nuevos** y rotan rápido: los vendors tardan en etiquetarlos. Por eso miramos también señales indirectas (community score, resultados en buscadores, typosquatting).

### 🔟 Cierre del caso: clasificar y documentar

Llegados aquí, la evidencia es concluyente. Cerramos las alertas:

**Alerta 8818 → TRUE POSITIVE** ✅ (phishing real: dominio typosquatting, urgencia falsa, enlace acortado malicioso ya suspendido):

![Cierre de la 8818 como True Positive](img/12-cierre-8818-true-positive.png)

Y rellenamos el **Informe de incidente** con: hora de la actividad, entidades afectadas y justificación:

![Informe de incidente de la 8818](img/13-incident-report-8818.png)

**Alerta 8817 → FALSE POSITIVE** ❌ — mismo remitente, pero en este caso el duplicado no aporta nueva actividad: el dominio ya está suspendido/irresoluble, el firewall bloqueó el acceso y solo hubo 1 evento dirigido a 1 usuario:

![Cierre de la 8817 como False Positive](img/19-cierre-8817-false-positive.png)

![Informe de incidente de la 8817](img/20-incident-report-8817.png)

> 📝 **Por qué importa el informe**: en un SOC real cada cierre queda documentado. Un FP bien justificado hoy evita alertas ruido mañana; un TP documentado alimenta la detección futura (reglas, blocklists, training de usuarios).

---

## 🎓 Lecciones aprendidas

1. **El phishing empieza por el correo, pero el daño se mide en la red**: siempre cruza la alerta de email con los logs de firewall/proxy en el SIEM para ver si alguien hizo clic.
2. **Los acortadores ocultan el destino**: resolverlos (urlscan/VirusTotal) antes de decidir nada.
3. **Re-analiza en VirusTotal**: un informe de hace 10 horas no vale; VT solo refleja lo que los *vendors* ya conocen.
4. **"Clean" ≠ "seguro"**: dominios de phishing nuevos pueden salir con 0 detecciones. Fíjate en el community score, el typosquatting y la inteligencia externa (AbuseIPDB, urlscan, buscadores).
5. **Clasifica siempre TP/FP con justificación**: es lo que convierte una alerta cerrada en conocimiento para el SOC.
6. **Documenta como si lo fuera a leer otra persona**: timestamps, IPs, entidades afectadas y por qué cerraste como cerraste.

---

## 📚 Glosario rápido

| Término | Significado |
|---------|-------------|
| **SOC** | Centro de Operaciones de Seguridad: equipo que vigila y responde a ciberataques 24/7. |
| **SIEM** | *Security Information and Event Management*: centraliza y correlaciona logs de toda la organización (ej. Splunk). |
| **IDS / IPS** | *Intrusion Detection/Prevention System*: detecta (IDS) o bloquea además (IPS) tráfico malicioso en la red. |
| **XDR** | Detección y respuesta extendida: correlaciona endpoints, red, identidad y correo en una sola plataforma. |
| **IOC** | *Indicator of Compromise*: evidencia técnica de un ataque (URL, IP, hash, dominio). |
| **True Positive (TP)** | La alerta es un ataque real. |
| **False Positive (FP)** | La alerta se disparó sin que existiera amenaza real. |
| **Triage** | Primera pasada sobre una alerta: priorizar e investigar lo básico. |
| **Typosquatting** | Dominio que imita a otro cambiando letras (`m1crosoft` → `microsoft`). |
| **Escalado** | Pasar una alerta/incidente a un tier superior o a otro equipo. |

---

## 💡 Ideas para ampliar este documento

Cosas que le vendrían muy bien si quieres convertirlo en un README/portfolio más completo:

1. **Diagrama del flujo de la alerta** con Mermaid (correo → SIEM → triage → VT/urlscan → TP/FP → informe).
2. **Tabla de severidades** de tu SOC simulado (Low/Medium/High/Critical) con ejemplos de cada una y tiempos de respuesta esperados (SLA).
3. **Mapeo a MITRE ATT&CK**: el phishing es la técnica `T1566`; el enlace acortado encaja en `T1566.002` (Spearphishing Link). Una sección "cómo encaja este caso en ATT&CK" da mucho nivel.
4. **Pyramid of Pain**: explica qué IOC de este caso son fáciles de cambiar para el atacante (URL de bit.ly) y cuáles duelen más (TTPs).
5. **Preguntas para autoevaluarte** al final (¿qué harías si el firewall NO hubiera bloqueado el enlace? ¿y si hubieran 500 destinatarios?).
6. **Otras fuentes de Threat Intelligence** para ampliar: `AlienVault OTX`, `IBM X-Force`, `Whois`, `Shodan`, `GreyNoise`.
7. **Versión en inglés** si lo vas a usar como portfolio (GitHub readme para reclutadores).
8. **Capturas extra**: la página de la regla/playbook que disparó la alerta y el detalle del `content` del correo completo.
9. **Enlaces a las salas de TryHackMe** relacionadas (Phishing Analysis, Intro to Cyber Defence) para quien quiera replicar el laboratorio.
10. **Badge/logo del SOC Simulator** y una portada con el conteo de alertas resueltas, para darle aspecto de proyecto.

---

*Documento elaborado por Julia — práctica "SOC Simulator: Introduction to Phishing" de TryHackMe, 10/11/2026.*
