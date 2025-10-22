# Makefile para FTP Sniffer

# Compilador y flags
CC = gcc
CFLAGS = -Wall -Wextra -O2 -g
LDFLAGS = -lpcap

# Archivos
TARGET = ftp_sniffer
SOURCES = main.c ftp_sniffer.c
HEADERS = ftp_sniffer.h
OBJECTS = $(SOURCES:.c=.o)

# Directorio de salida para archivos capturados
OUTPUT_DIR = ftp_captured_files

# Regla principal
all: $(TARGET)

# Compilar el ejecutable
$(TARGET): $(OBJECTS)
	@echo "Enlazando $(TARGET)..."
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)
	@echo "Compilación exitosa!"
	@echo ""
	@echo "Para ejecutar:"
	@echo "  sudo ./$(TARGET) -i <interfaz>"
	@echo ""
	@echo "Para ver ayuda:"
	@echo "  ./$(TARGET) -h"
	@echo ""

# Compilar archivos objeto
%.o: %.c $(HEADERS)
	@echo "Compilando $<..."
	$(CC) $(CFLAGS) -c $< -o $@

# Crear directorio de salida
$(OUTPUT_DIR):
	mkdir -p $(OUTPUT_DIR)

# Instalar dependencias (Ubuntu/Debian)
install-deps:
	@echo "Instalando dependencias (requiere sudo)..."
	sudo apt-get update
	sudo apt-get install -y libpcap-dev gcc make

# Ejecutar (requiere sudo)
run: $(TARGET) $(OUTPUT_DIR)
	@echo "Ejecutando sniffer (requiere permisos de administrador)..."
	sudo ./$(TARGET) -i any -v

# Ejecutar en interfaz específica
run-eth0: $(TARGET) $(OUTPUT_DIR)
	sudo ./$(TARGET) -i eth0 -v

run-wlan0: $(TARGET) $(OUTPUT_DIR)
	sudo ./$(TARGET) -i wlan0 -v

# Listar interfaces disponibles
list-interfaces: $(TARGET)
	sudo ./$(TARGET) -l

# Limpiar archivos compilados
clean:
	@echo "Limpiando archivos compilados..."
	rm -f $(OBJECTS) $(TARGET)
	@echo "Limpieza completa"

# Limpiar todo incluyendo archivos capturados
clean-all: clean
	@echo "Eliminando archivos capturados..."
	rm -rf $(OUTPUT_DIR)
	@echo "Limpieza completa"

# Verificar dependencias
check-deps:
	@echo "Verificando dependencias..."
	@which gcc > /dev/null || (echo "❌ gcc no encontrado" && exit 1)
	@which make > /dev/null || (echo "❌ make no encontrado" && exit 1)
	@ldconfig -p | grep libpcap > /dev/null || (echo "❌ libpcap no encontrada" && exit 1)
	@echo "✓ Todas las dependencias están instaladas"

# Test con captura de archivo pcap
test-pcap: $(TARGET)
	@echo "Nota: Para probar con archivo pcap, usa:"
	@echo "  tcpdump -i any -w ftp_test.pcap tcp port 21 or tcp"
	@echo "Luego puedes analizar el archivo con Wireshark o tcpdump"

# Ayuda
help:
	@echo "FTP Sniffer - Makefile"
	@echo ""
	@echo "Objetivos disponibles:"
	@echo "  make                  - Compilar el programa"
	@echo "  make run              - Compilar y ejecutar en todas las interfaces"
	@echo "  make run-eth0         - Compilar y ejecutar en eth0"
	@echo "  make run-wlan0        - Compilar y ejecutar en wlan0"
	@echo "  make list-interfaces  - Listar interfaces de red disponibles"
	@echo "  make install-deps     - Instalar dependencias (Ubuntu/Debian)"
	@echo "  make check-deps       - Verificar dependencias instaladas"
	@echo "  make clean            - Limpiar archivos compilados"
	@echo "  make clean-all        - Limpiar todo (incluye archivos capturados)"
	@echo "  make help             - Mostrar esta ayuda"
	@echo ""
	@echo "Ejemplos de uso:"
	@echo "  make && sudo ./ftp_sniffer -i eth0"
	@echo "  make run"
	@echo "  make && sudo ./ftp_sniffer -i any -o /tmp/ftp_files"

# Declarar objetivos que no son archivos
.PHONY: all clean clean-all run run-eth0 run-wlan0 install-deps check-deps help list-interfaces test-pcap
