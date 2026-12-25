# RedVisión

Analizador de red para **Linux, Windows, macOS y Android**, escrito en Rust con egui.

📖 **Manual de uso**: [español](docs/MANUAL.es.md) · [English](docs/MANUAL.en.md). También está dentro de la
app, en el apartado «Manual de uso», con buscador.

## Funciones

- **Panel**: resumen en tiempo real (equipo, router, dispositivos, alertas, tráfico y latencia).
- **Red y topología**: descubre los equipos activos de la subred y los dibuja en un mapa.
- **Puertos**: puertos a la escucha y conexiones de este equipo, y escáner de puertos TCP con lectura de banners.
- **Captura de paquetes**: captura en vivo, filtro, detalle por capas y vista hexadecimal; abre y guarda `.pcap`/`.pcapng`.
- **Análisis profundo**: protocolos, equipos que más hablan, conversaciones, DNS, sitios TLS (SNI), HTTP, DHCP y salud de TCP.
- **Latencia y pérdida**: ping o TCP continuo, jitter, percentil 95, MOS y traceroute.
- **Calidad (QoE)**: nota para voz, videollamadas, streaming, juegos y navegación.
- **Análisis DNS**: consultas de cualquier tipo, comparación de servidores, DNSSEC, SPF/DMARC/CAA y secuestro de NXDOMAIN.
- **Vulnerabilidades**: servicios expuestos, accesos anónimos, SNMP «public», UPnP, software antiguo; y revisión de este equipo (cortafuegos, antivirus, cifrado de disco, servicios expuestos, SSH, DNS, proxy, archivo hosts, Wi-Fi, Secure Boot, actualizaciones, control remoto, puertos abiertos a Internet por UPnP, DNS manipulado) y comprobación de contraseñas filtradas.
- **Estabilidad de la conexión**: ping cada segundo a cada salto de la ruta (como MTR), ancho de banda sostenido, bufferbloat y señal Wi-Fi durante 1-60 min, con diagnóstico de dónde empiezan los cortes y las pérdidas (tu red, el proveedor o Internet).
- **Informe completo** en HTML (imprimible como PDF) con la seguridad, las vulnerabilidades, el diagnóstico, los dispositivos y las alertas.
- **Intrusos y anomalías**: escaneos, suplantación ARP, DHCP no autorizado, inundaciones, túneles DNS, credenciales en claro, equipos nuevos o caídos, picos de tráfico, cambios de router o de DNS.
- **Monitorización**: tráfico por interfaz y disponibilidad de equipos vigilados.
- **Analizador Wi-Fi**: redes cercanas, tu conexión y su señal, espectro y canales más libres en 2.4 y 5 GHz,
  y avisos de seguridad (red abierta, WEP/WPA antiguo, posible punto de acceso falso).
- **Velocidad entre equipos**: como iperf, un equipo hace de servidor (puerto TCP 5201) y el otro mide
  bajada, subida y latencia con varias conexiones en paralelo.
- **Diagnóstico de la LAN**: dirección y DHCP, pérdida y latencia hasta el router, velocidad y dúplex del
  cable, señal Wi-Fi, errores de la interfaz, rutas duplicadas, DNS, salida a Internet, portal cautivo,
  MTU, IPv6, conflictos ARP y, si se pide, bufferbloat; con nota de salud y cómo arreglar cada problema.
- **Herramientas**: IP pública y proveedor, calculadora de subredes, Wake-on-LAN, fabricante por MAC,
  MTU de la ruta, descubrimiento UPnP (televisores, routers, NAS) y Bonjour/mDNS (impresoras, Chromecast,
  AirPlay), tabla ARP e interfaces y rutas del sistema.
- **Avisos e historial**: notificación del sistema ante alertas graves y alertas de los últimos 7 días entre sesiones.
- **Certificados HTTPS** (apartado propio en el menú): caducidad, nombre, firma y versiones de TLS; la auditoría de vulnerabilidades también revisa el certificado.
- **Whois** en Herramientas.
- **Velocidad de subida a Internet** en la prueba de calidad.
- **Exportar a CSV**: equipos, conexiones, alertas y hallazgos.
- **Idiomas**: español, inglés, portugués, francés y alemán (usa el del sistema la primera vez).
- **Temas**: oscuro, claro, medianoche y terminal; tamaño de la interfaz ajustable.
- Las preferencias y los equipos vigilados se guardan entre sesiones.

## Descargas

En **Releases** encontrarás, para cada versión:

| Sistema | Archivo |
|---|---|
| Linux | `RedVision-x.y.z-linux-x86_64.AppImage` (dale permiso de ejecución y ábrelo), `redvision_x.y.z_amd64.deb`, `.tar.gz`; para ARM de 64 bits (Raspberry Pi 4/5, portátiles ARM): `...-linux-aarch64.AppImage`, `redvision_x.y.z_arm64.deb`, `...-linux-aarch64.tar.gz` |
| Windows | `RedVision-x.y.z-windows-x64-setup.exe` (instalador) o `...-portable.exe`; para Windows en ARM (Snapdragon, Surface Pro X): `...-windows-arm64-setup.exe` o `...-windows-arm64-portable.exe` |
| macOS | `RedVision-x.y.z-macos-arm64.dmg` (Apple Silicon) o `...-macos-x86_64.dmg` (Intel) |
| Android | `RedVision-x.y.z-android-arm64.apk` (móviles y tabletas, Android 8 o superior) o `...-android-x86_64.apk` (Waydroid en Bazzite y otros Linux, emuladores). Sin root: funciones básicas; con root se activan la captura de paquetes, las conexiones del teléfono, la tabla ARP y la búsqueda Wi-Fi |

La app no está firmada: en Windows pulsa «Más información → Ejecutar de todas formas»; en macOS,
la primera vez abre la app con clic derecho → «Abrir».

Para publicar una versión nueva: `git tag v0.2.0 && git push origin v0.2.0`. GitHub Actions compila
los paquetes y los sube a Releases solo. Cada cambio en `main` también se compila y deja los paquetes en **Actions**.

### Firma del APK de Android

Si creas los secretos `ANDROID_KEYSTORE_BASE64` (el almacén `.jks` en base64) y `ANDROID_KEYSTORE_PASSWORD`
en el repositorio, cada versión del APK se firma con la misma clave y se puede actualizar sin desinstalar.
Sin ellos, cada compilación usa una clave nueva y hay que desinstalar la versión anterior antes de instalar la nueva.

## Requisitos para capturar paquetes en vivo

- **Linux**: ejecutar con `sudo`, o dar permiso una vez:
  `sudo setcap cap_net_raw,cap_net_admin=eip ./redvision`
- **Windows**: instalar Wireshark (incluye Npcap y `dumpcap`) y abrir la app como administrador.
- **macOS**: ejecutar con `sudo` (usa `tcpdump`).

El resto de funciones no necesitan permisos especiales. La ruta (traceroute) usa `traceroute`/`tracepath` en Linux y macOS y `tracert` en Windows.

## Si no abre en Windows (máquina virtual)

El `.exe` incluye el runtime de C (no hace falta instalar nada) y dos motores gráficos: prueba OpenGL y, si
no hay, se reabre con DirectX (por software si hace falta) y lo recuerda. Si falla, muestra el motivo y lo
guarda en `%APPDATA%\RedVision\error.log`. Opciones: `--renderer wgpu` (DirectX) o `--renderer glow` (OpenGL).

## Permisos de administrador

El botón **Elevar a superusuario** (**administrador** en Windows, en el menú lateral) reabre la app con permisos para capturar paquetes:
`pkexec` en Linux (solo da el permiso de captura), UAC en Windows y la contraseña de macOS.

## Compilar a mano

```sh
cargo build --release
./target/release/redvision
```

Úsala solo en redes y equipos propios o con permiso de su dueño.
