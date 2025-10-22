# FTP Sniffer - Herramienta de Análisis de Tráfico FTP

## 📋 Descripción

FTP Sniffer es una herramienta avanzada de captura y análisis de tráfico de red diseñada específicamente para detectar, reconstruir y analizar sesiones FTP (File Transfer Protocol). Esta herramienta captura paquetes en tiempo real, reconstruye flujos TCP, detecta comandos FTP, clasifica transferencias y reconstruye archivos transferidos.

## 🎯 Objetivo

Analizar y reconstruir sesiones FTP en tiempo real para comprender las dinámicas del protocolo, los comandos involucrados y los distintos modos de operación de transferencia, cumpliendo con los requerimientos de un proyecto de análisis de protocolos de red.

## ✨ Características Principales

### 1. Captura de Tráfico
- ✅ Captura de paquetes usando **libpcap**
- ✅ Soporte para múltiples interfaces de red
- ✅ Filtrado BPF personalizable
- ✅ Modo promiscuo para captura completa

### 2. Análisis de Sesiones FTP
- ✅ **Detección de sesiones de control** (puerto 21)
- ✅ **Detección de sesiones de datos** (puertos dinámicos)
- ✅ Vinculación automática entre sesiones de control y datos
- ✅ Seguimiento del estado de cada sesión

### 3. Análisis de Comandos FTP
- ✅ **USER/PASS** - Autenticación
- ✅ **TYPE** - Detección de modo ASCII/BINARY/IMAGE
- ✅ **PORT** - Modo activo
- ✅ **PASV** - Modo pasivo
- ✅ **RETR** - Descarga de archivos
- ✅ **STOR/APPE** - Subida de archivos
- ✅ **REST** - Reanudación de transferencias
- ✅ **QUIT** - Cierre de sesión

### 4. Clasificación de Transferencias

#### Tipos de Transferencia:
- **ASCII** - Transferencia en modo texto
- **BINARY/IMAGE** - Transferencia en modo binario

#### Modos de Conexión:
- **ACTIVE** - El servidor se conecta al cliente (PORT)
- **PASSIVE** - El cliente se conecta al servidor (PASV)

### 5. Reconstrucción de Datos
- ✅ Reconstrucción de flujos TCP
- ✅ Reordenamiento de paquetes por número de secuencia
- ✅ Reconstrucción completa de archivos transferidos
- ✅ Detección de transferencias incompletas

### 6. Detección de Reanudación (REST)
- ✅ Detección del comando REST
- ✅ Tracking del offset de reanudación
- ✅ Estadísticas de transferencias reanudadas

### 7. Metadatos y Estadísticas
- ✅ Tamaños de archivos transferidos
- ✅ Tiempos de transferencia
- ✅ Velocidades de transferencia (KB/s, Mbps)
- ✅ Contadores de comandos y respuestas
- ✅ Estadísticas globales de sesiones
- ✅ Timestamps de inicio/fin

## 🛠️ Requerimientos Técnicos

### Dependencias del Sistema
- **Sistema Operativo**: Linux (Ubuntu, Debian, etc.)
- **Compilador**: GCC (GNU Compiler Collection)
- **Librería**: libpcap-dev
- **Herramientas**: make

### Instalación de Dependencias

#### Ubuntu/Debian:
```bash
sudo apt-get update
sudo apt-get install -y libpcap-dev gcc make
```

#### O usando el Makefile:
```bash
make install-deps
```

#### Verificar dependencias:
```bash
make check-deps
```

## 📦 Compilación

### Compilación básica:
```bash
make
```

### Limpiar y recompilar:
```bash
make clean && make
```

### Verificar errores:
```bash
make 2>&1 | grep -i error
```

## 🚀 Uso

### Sintaxis Básica
```bash
sudo ./ftp_sniffer [opciones]
```

### Opciones Disponibles

| Opción | Descripción |
|--------|-------------|
| `-i, --interface <interfaz>` | Interfaz de red a monitorear (default: any) |
| `-f, --filter <filtro>` | Filtro BPF personalizado |
| `-o, --output <directorio>` | Directorio para guardar archivos |
| `-s, --save` | Guardar archivos transferidos (default) |
| `-n, --no-save` | No guardar archivos transferidos |
| `-v, --verbose` | Modo verbose (default) |
| `-q, --quiet` | Modo silencioso |
| `-h, --help` | Mostrar ayuda |
| `-l, --list` | Listar interfaces disponibles |

### Ejemplos de Uso

#### 1. Listar interfaces disponibles:
```bash
sudo ./ftp_sniffer -l
```

#### 2. Capturar en todas las interfaces:
```bash
sudo ./ftp_sniffer -i any
```

#### 3. Capturar en interfaz específica:
```bash
sudo ./ftp_sniffer -i eth0
sudo ./ftp_sniffer -i wlan0
```

#### 4. Guardar archivos en directorio personalizado:
```bash
sudo ./ftp_sniffer -i any -o /tmp/ftp_captures
```

#### 5. No guardar archivos, solo análisis:
```bash
sudo ./ftp_sniffer -i eth0 -n
```

#### 6. Modo silencioso:
```bash
sudo ./ftp_sniffer -i eth0 -q
```

#### 7. Filtro personalizado (solo control FTP):
```bash
sudo ./ftp_sniffer -i eth0 -f "tcp port 21"
```

#### 8. Usando el Makefile:
```bash
make run              # Ejecutar en 'any'
make run-eth0         # Ejecutar en eth0
make run-wlan0        # Ejecutar en wlan0
```

## 📊 Salida del Programa

### 1. Información de Sesiones de Control
```
[+] Nueva sesión FTP de control #0
    Cliente: 192.168.1.100:54321
    Servidor: 192.168.1.1:21
    
[→] Comando: USER anonymous
[←] Respuesta: 331 Please specify the password
[→] Comando: PASS anonymous@
[←] Respuesta: 230 Login successful
    [✓] Usuario autenticado: anonymous
```

### 2. Información de Conexiones de Datos
```
[+] Nueva conexión de datos FTP #0
    Cliente: 192.168.1.100:54322
    Servidor: 192.168.1.1:20
    Archivo: archivo.zip
    Tipo: BINARY
    Modo: PASSIVE
    Dirección: DOWNLOAD
```

### 3. Información de Transferencias
```
[✓] Transferencia completada #0
=== Información de Transferencia ===
Archivo: archivo.zip
Tipo: BINARY
Modo: PASSIVE
Dirección: DOWNLOAD (RETR)
Tamaño: 1048576 bytes (1024.00 KB / 1.00 MB)
Tiempo de transferencia: 2.50 segundos
Velocidad promedio: 409.60 KB/s (3.28 Mbps)
Estado: COMPLETO

[💾] Archivo guardado: ./ftp_captured_files/archivo.zip (1048576 bytes)
```

### 4. Estadísticas Finales
```
╔════════════════════════════════════════════╗
║     ESTADÍSTICAS DEL SNIFFER FTP          ║
╠════════════════════════════════════════════╣
║ SESIONES:                                  ║
║   Total de sesiones: 5                     ║
║   Sesiones activas: 2                      ║
║   Sesiones completadas: 3                  ║
║   Sesiones fallidas: 0                     ║
║                                            ║
║ TRANSFERENCIAS:                            ║
║   Total de transferencias: 10              ║
║   Transferencias completadas: 8            ║
║   Transferencias incompletas: 2            ║
║   Transferencias reanudadas: 1             ║
║                                            ║
║ TIPOS Y MODOS:                             ║
║   Transferencias ASCII: 2                  ║
║   Transferencias BINARY: 6                 ║
║   Modo ACTIVE: 3                           ║
║   Modo PASSIVE: 5                          ║
║                                            ║
║ DATOS:                                     ║
║   Total bytes transferidos: 104857600      ║
║   (100.00 MB)                              ║
╚════════════════════════════════════════════╝
```

## 🏗️ Arquitectura del Sistema

### Estructuras Principales

#### 1. FTPSniffer
Estructura principal que contiene:
- Handle de pcap
- Filtros y configuración
- Arrays de sesiones de control
- Arrays de conexiones de datos
- Estadísticas globales

#### 2. FTPControlSession
Sesión de control FTP:
- Direcciones cliente/servidor
- Estado de la sesión
- Tipo de transferencia (ASCII/BINARY)
- Modo de conexión (ACTIVE/PASSIVE)
- Información de autenticación
- Comandos y respuestas

#### 3. FTPDataConnection
Conexión de datos FTP:
- Direcciones cliente/servidor
- Vinculación con sesión de control
- Buffer de datos
- Información del archivo
- Metadatos de transferencia
- Tracking de reanudación (REST)

### Flujo de Procesamiento

```
┌─────────────────┐
│ Captura pcap    │
└────────┬────────┘
         │
         v
┌─────────────────┐
│ packet_handler  │
└────────┬────────┘
         │
    ┌────┴────┐
    │         │
    v         v
Control     Datos
  FTP       FTP
    │         │
    v         v
Comandos  Reconstrucción
Análisis  de archivos
    │         │
    └────┬────┘
         v
    Estadísticas
```

## 🔍 Algoritmo de Análisis

### Clasificación de Transferencias

```c
1. Detectar comando TYPE:
   - TYPE A → ASCII
   - TYPE I → BINARY/IMAGE

2. Detectar modo de conexión:
   - Comando PORT → ACTIVE
   - Comando PASV → PASSIVE

3. Detectar operaciones:
   - RETR → Download
   - STOR/APPE → Upload
   - REST <offset> → Reanudación

4. Vincular sesiones:
   - Parsear PORT/PASV para obtener puerto de datos
   - Crear conexión de datos cuando se detecta
   - Transferir metadatos de control a datos

5. Reconstruir flujos:
   - Ordenar paquetes por TCP sequence number
   - Acumular datos en buffer
   - Detectar FIN flag para completar transferencia
```

## 📁 Estructura del Proyecto

```
FTP/
├── main.c                    # Punto de entrada, manejo de CLI
├── ftp_sniffer.h            # Definiciones y estructuras
├── ftp_sniffer.c            # Implementación principal
├── Makefile                 # Sistema de compilación
├── README.md                # Este archivo
├── INSTALL.md               # Guía de instalación
├── GUIA_SIN_SUDO.md        # Alternativas sin sudo
├── DOCUMENTACION_TECNICA.md # Documentación técnica detallada
├── test.sh                  # Script de pruebas
├── install_helper.sh        # Helper de instalación
└── ftp_captured_files/     # Archivos capturados (creado automáticamente)
```

## 🧪 Pruebas

### Configurar un servidor FTP de prueba

#### Opción 1: vsftpd
```bash
# Instalar
sudo apt-get install vsftpd

# Configurar
sudo nano /etc/vsftpd.conf
# Descomentar: anonymous_enable=YES

# Reiniciar
sudo systemctl restart vsftpd

# Verificar
sudo systemctl status vsftpd
```

#### Opción 2: pyftpdlib (Python)
```bash
# Instalar
pip3 install pyftpdlib

# Ejecutar servidor FTP simple
python3 -m pyftpdlib -p 21 -w
```

### Realizar pruebas

#### Terminal 1 - Ejecutar sniffer:
```bash
sudo ./ftp_sniffer -i lo -v
```

#### Terminal 2 - Cliente FTP:
```bash
ftp localhost
# user: anonymous
# pass: (vacío o cualquier email)
ftp> type binary
ftp> passive
ftp> get archivo.txt
ftp> put otro_archivo.txt
ftp> quit
```

### Pruebas con REST (Reanudación)
```bash
ftp> type binary
ftp> rest 1000
ftp> retr archivo_grande.zip
```

## 🐛 Resolución de Problemas

### Error: Permission denied
```bash
# Solución: Ejecutar con sudo
sudo ./ftp_sniffer -i eth0
```

### Error: libpcap not found
```bash
# Instalar libpcap
sudo apt-get install libpcap-dev
```

### No se capturan paquetes
```bash
# Verificar interfaz
ip addr show

# Listar interfaces disponibles
sudo ./ftp_sniffer -l

# Probar con 'any'
sudo ./ftp_sniffer -i any
```

### Los archivos no se guardan
```bash
# Verificar permisos del directorio
ls -ld ftp_captured_files/

# Especificar directorio con permisos
sudo ./ftp_sniffer -i eth0 -o /tmp/ftp_files
```

## 🔒 Consideraciones de Seguridad

- ⚠️ Esta herramienta captura tráfico de red en modo promiscuo
- ⚠️ Requiere privilegios de administrador (sudo)
- ⚠️ No usar en redes sin autorización
- ⚠️ Los archivos capturados pueden contener información sensible
- ⚠️ FTP transmite credenciales en texto plano
- ⚠️ Solo para fines educativos y de investigación

## 📚 Referencias

- [RFC 959 - File Transfer Protocol (FTP)](https://tools.ietf.org/html/rfc959)
- [RFC 2228 - FTP Security Extensions](https://tools.ietf.org/html/rfc2228)
- [libpcap Documentation](https://www.tcpdump.org/manpages/pcap.3pcap.html)
- [TCP/IP Illustrated](https://en.wikipedia.org/wiki/TCP/IP_Illustrated)

## 👥 Autor

Proyecto desarrollado como parte de un trabajo de redes de computadoras para el análisis y comprensión del protocolo FTP.

## 📄 Licencia

Este proyecto es de código abierto y está disponible para fines educativos.

## 🤝 Contribuciones

Las mejoras y sugerencias son bienvenidas. Algunas áreas de mejora:

- [ ] Reordenamiento avanzado de paquetes TCP
- [ ] Soporte para FTPS (FTP over SSL/TLS)
- [ ] Exportación de estadísticas en formato JSON/CSV
- [ ] Interfaz gráfica (GUI)
- [ ] Soporte para IPv6
- [ ] Detección de anomalías y ataques

## 📞 Soporte

Para problemas o preguntas:
1. Revisa la sección de Resolución de Problemas
2. Consulta INSTALL.md y GUIA_SIN_SUDO.md
3. Verifica que todas las dependencias estén instaladas

---

**Nota**: Esta herramienta debe usarse únicamente en entornos controlados y con autorización adecuada. El autor no se responsabiliza por el uso indebido de esta herramienta.
