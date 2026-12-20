# SOC Analyst — Triaje de alertas de phishing (SOC Simulator, TryHackMe)

![TryHackMe SOC Simulator](https://img.shields.io/badge/plataforma-THM_SOC_Simulator-213547) ![SIEM](https://img.shields.io/badge/SIEM-Splunk-65a637) ![TI](https://img.shields.io/badge/TI-VirusTotal_|_urlscan.io_|_AbuseIPDB-394BAE) ![Veredicto](https://img.shields.io/badge/veredicto-1TP_|_1FP-brightgreen)

> Documentación de una sesión de triaje real en el **SOC Simulator de TryHackMe** (escenario *Introduction to Phishing*): qué es un SOC, qué hace un analista Tier 1, y la investigación completa de una campaña de phishing por spearphishing — de la alerta al cierre documentado, con SIEM (Splunk) y threat intelligence (VirusTotal, urlscan.io, AbuseIPDB).

---

## 📌 Resumen ejecutivo

**Situación:** un empleado recibe un correo que suplanta a Microsoft con un enlace acortado `bit.ly`. Un host interno intenta acceder al enlace y el firewall lo bloquea. Dos alertas llegan a la cola del analista.

**Qué hice:** triaje de las 5 alertas del turno, priorización por severidad, investigación del remitente, del enlace y del dominio con 4 fuentes cruzadas (Splunk, VirusTotal, urlscan.io, AbuseIPDB), verificación en el SIEM de quién envió/a quién/cuándo, y cierre documentado de las alertas.

**Resultado:** 1 **True Positive** (phishing real: dominio typosquatting + enlace acortado malicioso suspendido por Bitly) y 1 **False Positive** (duplicado sin actividad nueva), ambos con informe de incidente con hora, entidades afectadas y justificación.

---

## 🧪 Indicadores de compromiso (IoCs)

| Tipo | Valor | Notas |
|------|-------|-------|
| Dominio | `m1crosoftsupport.co` | **Typosquatting** de Microsoft ("m1**c**rosoft"). VT: 0/92 detecciones pero *community score −2*; no resuelve en DNS (AbuseIPDB). Dominio nuevo → bajo en los vendors. |
| URL | `http://bit.ly/3sHkX3da12340` | Acortador que oculta el destino. **Bitly suspendió la cuenta** que lo creó. VT: 4/93. |
| IP (destino del enlace) | `67.199.248.11` | Bitly (Google Cloud, US). |
| IP (cuerpo del correo) | `102.89.222.143` | IP falsa de "inicio de sesión" que el phishing muestra (Lagos, Nigeria) — no verificada. |
| Remitente | `no-reply@m1crosoftsupport.co` | Suplanta a Microsoft Account Security. |
| Destinatario | `c.allen@thetrydaily.thm` | **Único** destinatario → ataque dirigido (spear phishing). |
| Host interno | `10.20.2.17` | Intentó acceder al enlace; **bloqueado** por el firewall. |

## ⏱️ Timeline de la actividad (11/10/2026)

| Hora (local) | Evento |
|--------------|--------|
| **06:21:17** | Firewall bloquea acceso desde `10.20.2.17` a `bit.ly/3sHkX3da12340` (`Action: blocked`, regla *Blocked Websites*) → alerta **8816 (High)** |
| **06:22:21** | Llega el correo de phishing a `c.allen` (remitente `no-reply@m1crosoftsupport.co`) → alertas **8817/8818 (Medium)** |
| (mismo turno) | Investigación: VT + urlscan + 2 búsquedas en Splunk → cierres 8818 (TP) y 8817 (FP) con informe |

> 🔎 *Observación de analista:* el evento de firewall (06:21:17) antecede al timestamp del correo (06:22:21) en los logs del simulador. En un caso real ese desfase obligaría a revisar relojes/NTP de las fuentes antes de fijar la secuencia causal — lo dejo anotado como hallazgo de calidad de datos.

## 🎭 Mapeo MITRE ATT&CK

| Técnica | Nombre | Evidencia en este caso |
|---------|--------|------------------------|
| **T1566.002** | Phishing: Spearphishing Link | Correo con enlace acortado a un solo destinatario |
| **T1583.001** | Acquire Infrastructure: Domains | Dominio typosquatting `m1crosoftsupport.co` creado para la campaña |

---

## 🏢 Contexto: qué es un SOC y qué hace el analista

Un **SOC** (*Security Operations Center*) es la unidad centralizada que **vigila, detecta, analiza y responde** a incidentes de ciberseguridad 24/7. El analista Tier 1:

- Monitoriza infraestructura y **patrones de tráfico**; trabaja sobre **SIEM, IDS, IPS, XDR**, registros y alertas.
- Hace **triage**: prioriza por severidad, investiga, y decide si cada alerta es *true positive* o *false positive*.
- **Escala** a Tier 2/3 según severidad y documenta todo.

### Alertas más comunes de un turno

| Tipo | Ejemplo |
|------|---------|
| 🎣 Phishing | Correos con enlaces/adjuntos maliciosos |
| 🔑 Accesos no autorizados | Logins fallidos, inicios desde ubicaciones imposibles |
| ☠️ Actividad maliciosa en endpoints | Malware, procesos sospechosos |
| 🌐 Tráfico anómalo | Conexiones a dominios/IPs maliciosos, exfiltración |

### Las 5 preguntas antes de tratar una alerta

1. **¿Quién** ha enviado el correo / generado el evento?
2. **¿A quién** se ha enviado? (¿1 usuario o toda la empresa?)
3. **¿Cuándo** se ha enviado? (timestamp exacto para correlacionar en el SIEM)
4. **¿Qué** ha pasado? (¿clic?, ¿bloqueo?, ¿ejecución?)
5. **¿Por qué** está saltando esta alerta? (¿qué regla la disparó?)

Con las respuestas, se **trata la alerta según su severidad** y se documenta el cierre.

---

## 🔍 Investigación paso a paso

### 1. La cola de alertas — priorizar por severidad

Cinco alertas en el turno. Primero la **High** (8816), luego las Medium (8817/8818). La cola ordenada por severidad dicta el orden de trabajo.

![Alert queue del SOC Simulator](img/02-alert-queue-lista.png)

### 2. Anatomía del correo de phishing — las 5 preguntas

Al expandir la alerta, los metadatos responden todo: remitente `no-reply@m1crosoftsupport.co` (**typosquatting**: un "1" en vez de "i"), un único destinatario, asunto con **urgencia falsa** (*"Unusual Sign-In Activity"*), y un cuerpo que presiona para hacer clic en un enlace acortado.

![Detalle de la alerta de phishing](img/01-alert-queue-detalle-8817.png)

### 3. La alerta High de firewall — alguien hizo clic (o lo intentó)

Un host interno (`10.20.2.17`) intentó resolver el enlace del correo. El firewall lo **bloqueó** — pero toca verificar que nadie llegó al destino.

![Detalle de la alerta 8816 del firewall](img/04-alerta-8816-firewall.png)

### 4. VirusTotal: pocos motores lo marcan (y lo que sabe ya caduca)

**4/93 detecciones** para la URL. El informe inicial databa de **hace 10 horas** — en phishing, un enlace puede cambiar en horas: **Reanalyze** antes de decidir nada.

![VirusTotal informe de la URL](img/06-virustotal-antes-reanalyze.png)
![VirusTotal tras reanalizar](img/07-virustotal-reanalyze.png)

> ⚠️ VirusTotal solo agrega lo que los **vendors ya conocen**. Un dominio nuevo de phishing puede salir limpio — no es señal de seguridad.

### 5. urlscan.io: ver el enlace sin abrirlo

urlscan visita la URL en sandbox. Las transacciones HTTP muestran la cadena de redirección y, en la captura, la confirmación clave:

![urlscan.io — transacciones HTTP](img/09-urlscan-http-transactions.png)

![Bitly suspendido — captura de urlscan.io](img/10-urlscan-bitly-suspendido.png)

> 🚫 *"This URL is no longer available because it was created by a **suspended account**"* — Bitly suspendió el enlace por violación de su política de uso. Fuerte indicador de malicia.

### 6. Splunk: correlacionar con los logs del SIEM

Con la URL como IOC, busco si algún host alcanzó el destino:

```spl
URL="http://bit.ly/3sHkX3da12340"
```

→ **1 evento**: el log del firewall a las 06:21:17 con `Action: blocked` desde `10.20.2.17`. Encaja con la alerta 8816: **el intento no tuvo éxito**.

![Splunk — búsqueda por URL](img/11-splunk-busqueda-url.png)

Ahora el remitente, para dimensionar la campaña:

```spl
sender="no-reply@m1crosoftsupport.co"
```

→ **1 evento** = **un solo destinatario**. No es una campaña masiva: es **spear phishing dirigido** a `c.allen`.

![Splunk — búsqueda por remitente](img/14-splunk-busqueda-sender.png)

### 7. El dominio del remitente: "clean" no significa seguro

Tres fuentes, tres señales indirectas de malicia:

- **AbuseIPDB**: ni siquiera puede resolver `m1crosoftsupport.co`.
  ![AbuseIPDB — dominio irresoluble](img/15-abuseipdb.png)
- **urlscan.io**: 0 escaneos del dominio (nadie lo ha visto — muy nuevo).
  ![urlscan.io — dominio sin historial](img/16-urlscan-dominio-sin-resultados.png)
- **VirusTotal**: 0/92 detecciones… pero **community score −2** (la comunidad lo vota malicioso), y Google ya indexa análisis de campañas previas con ese dominio.
  ![VirusTotal — dominio](img/17-virustotal-dominio.png)
  ![VirusTotal — detalles del dominio](img/18-virustotal-dominio-detalles.png)

### 8. Cierre y documentación

Con la evidencia completa, cierro y documento:

**8818 → TRUE POSITIVE** (dominio typosquatting + urgencia falsa + enlace acortado suspendido + intento de acceso desde la red interna):

![Cierre 8818 como True Positive](img/12-cierre-8818-true-positive.png)
![Informe de incidente de la 8818](img/13-incident-report-8818.png)

**8817 → FALSE POSITIVE** (duplicado del mismo remitente sin actividad nueva; dominio suspendido/irresoluble; acceso bloqueado y verificado en el SIEM):

![Cierre 8817 como False Positive](img/19-cierre-8817-false-positive.png)
![Informe de incidente de la 8817](img/20-incident-report-8817.png)

> 📝 Cada cierre documentado alimenta la detección futura: reglas, blocklists y formación de usuarios.

---

## 🎓 Lecciones aprendidas

1. **El daño se mide en la red, no en la bandeja de entrada**: cruce siempre la alerta de email con firewall/proxy en el SIEM.
2. **Los acortadores ocultan el destino** — resuélvelos con urlscan/VirusTotal antes de decidir.
3. **Re-analiza en VirusTotal**: un informe de hace horas puede estar obsoleto.
4. **"Clean" ≠ seguro**: dominios nuevos rotan rápido y los vendors tardan; mira *community score*, typosquatting y OSINT de apoyo.
5. **Clasifica TP/FP con justificación** — una alerta cerrada mal es ruido mañana.
6. **Documenta para otro analista**: timestamps, entidades afectadas y por qué cerraste como cerraste.

## 🔧 Limitaciones y qué haría diferente

- **Verificar la IP del cuerpo del correo** (`102.89.222.143`) en AbuseIPDB/Talos — pendiente en esta sesión (el dominio no resuelve, pero esa IP sí era consultable).
- **Detonación controlada del destino real**: el enlace de Bitly estaba suspendido, así que no se pudo analizar la URL final detrás del acortador (con más tiempo: buscar la URL en escaneos históricos de urlscan).
- **Calidad de datos**: revisar el desfase de timestamps firewall (06:21) vs. correo (06:22) — en producción, comprobar NTP.
- **Alcance**: escenario guiado de simulador. El siguiente paso natural es analizar un `.eml` real (cabeceras SPF/DKIM/DMARC) — sala *Phishing Analysis* de THM.

---

## 📚 Glosario

| Término | Significado |
|---------|-------------|
| **SOC** | Centro de Operaciones de Seguridad: vigilancia y respuesta 24/7. |
| **SIEM** | Centraliza y correlaciona logs de toda la organización (ej. Splunk). |
| **IDS / IPS** | Detecta (IDS) o bloquea además (IPS) tráfico malicioso. |
| **XDR** | Detección y respuesta extendida: endpoints + red + identidad + correo. |
| **IOC** | Indicador de compromiso: URL, IP, hash, dominio. |
| **TP / FP** | True Positive (ataque real) / False Positive (falsa alarma). |
| **Triaje** | Primera pasada sobre una alerta: priorizar e investigar. |
| **Typosquatting** | Dominio que imita a otro cambiando caracteres (`m1crosoft` → `microsoft`). |

---

*Práctica: SOC Simulator — Introduction to Phishing (TryHackMe), sesión del 10/11/2026. Documentado por [Julia Roxana Natera](https://github.com/roxanatera).*
