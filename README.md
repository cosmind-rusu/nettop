# nettop

Monitor de red local con interfaz web (Go + nmap + tshark). Pensado para la red WiFi "cliko".

## Qué hace

- **Dispositivos** — escaneo nmap (descubrimiento + puertos/servicios) con MAC/fabricante fusionado desde la tabla ARP.
- **Tráfico** — captura tshark mostrando consultas DNS, dominios TLS (SNI) y peticiones HTTP de *tu propio equipo*.
- **Vecinos (ARP)** — dispositivos vistos recientemente con fabricante.
- **Conexiones** — conexiones activas del equipo (ss).
- **Interfaces** — contadores de tráfico por interfaz.

## Requisitos

- `nmap` en modo usuario: `~/tools/nmap` (wrapper `~/.local/bin/nmap`).
- `tshark` + permisos de captura sin root:
  ```bash
  sudo apt-get install -y tshark libcap2-bin
  sudo setcap cap_net_raw,cap_net_admin+eip /usr/bin/dumpcap
  ```

## Compilar y ejecutar

```bash
export GOROOT=$HOME/go GOPATH=$HOME/gopath PATH=$HOME/go/bin:$PATH
cd ~/Desktop/nettop
go build -o nettop .
./nettop -addr :8090
```

Abre http://localhost:8090

## Flags

- `-addr` :8090 (puerto)
- `-iface` interfaz (auto-detecta `wlp2s0` si está vacío)
- `-subnet` red a escanear (auto-detecta la del interfaz)

## Nota sobre lo que se ve

- **Tu propio tráfico**: dominios visibles vía DNS y SNI. La ruta completa de las URLs va cifrada (HTTPS), así que solo se ve el dominio, no la ruta.
- **Otros dispositivos**: tráfico cifrado por WPA2. Solo se ve actividad broadcast (ARP/DHCP/mDNS) y su presencia, no sus peticiones.
