#!/bin/bash

# Script de pruebas para FTP Sniffer
# Este script ayuda a configurar un entorno de prueba y ejecutar el sniffer

set -e

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

echo -e "${BLUE}╔══════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║         FTP Sniffer - Script de Pruebas             ║${NC}"
echo -e "${BLUE}╚══════════════════════════════════════════════════════╝${NC}"
echo ""

# Función para imprimir mensajes
print_success() {
    echo -e "${GREEN}[✓]${NC} $1"
}

print_error() {
    echo -e "${RED}[✗]${NC} $1"
}

print_info() {
    echo -e "${BLUE}[i]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[!]${NC} $1"
}

# Verificar si se ejecuta como root
check_root() {
    if [ "$EUID" -ne 0 ]; then
        print_warning "Este script necesita privilegios de root para algunas operaciones"
        print_info "Recomendación: ejecutar con 'sudo ./test.sh'"
        return 1
    fi
    return 0
}

# Verificar dependencias
check_dependencies() {
    print_info "Verificando dependencias..."
    
    local all_ok=true
    
    # GCC
    if command -v gcc &> /dev/null; then
        print_success "gcc encontrado"
    else
        print_error "gcc no encontrado"
        all_ok=false
    fi
    
    # Make
    if command -v make &> /dev/null; then
        print_success "make encontrado"
    else
        print_error "make no encontrado"
        all_ok=false
    fi
    
    # libpcap
    if ldconfig -p | grep -q libpcap; then
        print_success "libpcap encontrado"
    else
        print_error "libpcap no encontrado"
        all_ok=false
    fi
    
    # FTP client
    if command -v ftp &> /dev/null; then
        print_success "cliente ftp encontrado"
    else
        print_warning "cliente ftp no encontrado (opcional)"
    fi
    
    if [ "$all_ok" = false ]; then
        print_error "Faltan dependencias. Ejecuta: make install-deps"
        return 1
    fi
    
    print_success "Todas las dependencias están instaladas"
    return 0
}

# Compilar el proyecto
compile_project() {
    print_info "Compilando proyecto..."
    
    if make clean && make; then
        print_success "Compilación exitosa"
        return 0
    else
        print_error "Error en la compilación"
        return 1
    fi
}

# Listar interfaces
list_interfaces() {
    print_info "Interfaces de red disponibles:"
    echo ""
    
    if check_root; then
        ./ftp_sniffer -l
    else
        ip addr show | grep -E "^[0-9]+:" | awk '{print $2}' | sed 's/:$//'
    fi
    
    echo ""
}

# Instalar servidor FTP de prueba
install_test_server() {
    print_info "¿Deseas instalar un servidor FTP de prueba? (pyftpdlib)"
    read -p "Continuar? [y/N]: " -n 1 -r
    echo
    
    if [[ $REPLY =~ ^[Yy]$ ]]; then
        print_info "Instalando pyftpdlib..."
        
        if command -v pip3 &> /dev/null; then
            pip3 install --user pyftpdlib
            print_success "pyftpdlib instalado"
            print_info "Para iniciar el servidor: python3 -m pyftpdlib -p 21 -w"
        else
            print_error "pip3 no encontrado. Instala Python 3 y pip3 primero."
            return 1
        fi
    fi
}

# Iniciar servidor FTP de prueba
start_test_server() {
    print_info "Iniciando servidor FTP de prueba..."
    
    if ! command -v python3 &> /dev/null; then
        print_error "Python3 no encontrado"
        return 1
    fi
    
    # Verificar si pyftpdlib está instalado
    if ! python3 -c "import pyftpdlib" 2>/dev/null; then
        print_warning "pyftpdlib no está instalado"
        install_test_server
    fi
    
    # Crear directorio temporal para FTP
    mkdir -p /tmp/ftp_test_data
    echo "Archivo de prueba para FTP Sniffer" > /tmp/ftp_test_data/test_file.txt
    dd if=/dev/urandom of=/tmp/ftp_test_data/binary_test.bin bs=1M count=1 2>/dev/null
    
    print_info "Servidor FTP iniciándose en puerto 2121 (no requiere sudo)..."
    print_info "Usuario: anonymous, Sin contraseña"
    print_info "Directorio: /tmp/ftp_test_data"
    echo ""
    print_warning "Presiona Ctrl+C para detener el servidor"
    echo ""
    
    cd /tmp/ftp_test_data
    python3 -m pyftpdlib -p 2121 -w &
    SERVER_PID=$!
    
    sleep 2
    
    if ps -p $SERVER_PID > /dev/null; then
        print_success "Servidor FTP iniciado (PID: $SERVER_PID)"
        echo $SERVER_PID > /tmp/ftp_test_server.pid
        return 0
    else
        print_error "Error al iniciar el servidor"
        return 1
    fi
}

# Detener servidor de prueba
stop_test_server() {
    if [ -f /tmp/ftp_test_server.pid ]; then
        PID=$(cat /tmp/ftp_test_server.pid)
        if ps -p $PID > /dev/null; then
            print_info "Deteniendo servidor FTP (PID: $PID)..."
            kill $PID
            rm /tmp/ftp_test_server.pid
            print_success "Servidor detenido"
        fi
    else
        print_warning "No se encontró servidor FTP en ejecución"
    fi
}

# Ejecutar sniffer
run_sniffer() {
    local interface=${1:-lo}
    
    if ! check_root; then
        print_error "Se requiere sudo para ejecutar el sniffer"
        print_info "Ejecuta: sudo ./test.sh run-sniffer $interface"
        return 1
    fi
    
    print_info "Ejecutando FTP Sniffer en interfaz: $interface"
    print_warning "Presiona Ctrl+C para detener"
    echo ""
    
    ./ftp_sniffer -i "$interface" -v
}

# Ejecutar prueba completa
run_full_test() {
    print_info "Iniciando prueba completa..."
    echo ""
    
    # Verificar root
    if ! check_root; then
        print_error "Se requiere sudo para la prueba completa"
        return 1
    fi
    
    # Compilar
    if ! compile_project; then
        return 1
    fi
    
    echo ""
    
    # Iniciar servidor
    start_test_server
    
    echo ""
    print_info "Servidor FTP listo. Ahora:"
    print_info "1. En otra terminal, ejecuta el sniffer:"
    print_info "   sudo ./ftp_sniffer -i lo -v"
    print_info ""
    print_info "2. En otra terminal, conecta con FTP:"
    print_info "   ftp localhost 2121"
    print_info "   user: anonymous"
    print_info "   pass: (presiona Enter)"
    print_info "   ftp> type binary"
    print_info "   ftp> passive"
    print_info "   ftp> get test_file.txt"
    print_info "   ftp> get binary_test.bin"
    print_info "   ftp> quit"
    echo ""
    
    read -p "Presiona Enter para detener el servidor de prueba..."
    
    stop_test_server
}

# Generar tráfico FTP de prueba
generate_test_traffic() {
    print_info "Generando tráfico FTP de prueba..."
    
    # Verificar si hay servidor FTP
    if ! nc -z localhost 2121 2>/dev/null; then
        print_warning "No hay servidor FTP en puerto 2121"
        print_info "Inicia el servidor primero: ./test.sh start-server"
        return 1
    fi
    
    print_info "Conectando al servidor FTP..."
    
    # Crear script FTP
    cat > /tmp/ftp_commands.txt <<EOF
user anonymous
pass anonymous@
type binary
passive
get test_file.txt
get binary_test.bin
quit
EOF
    
    # Ejecutar comandos FTP
    ftp -n localhost 2121 < /tmp/ftp_commands.txt
    
    rm /tmp/ftp_commands.txt
    
    print_success "Tráfico FTP generado"
}

# Mostrar ayuda
show_help() {
    echo "Uso: $0 [comando]"
    echo ""
    echo "Comandos disponibles:"
    echo "  check-deps           Verificar dependencias"
    echo "  compile              Compilar el proyecto"
    echo "  list-interfaces      Listar interfaces de red"
    echo "  install-server       Instalar servidor FTP de prueba"
    echo "  start-server         Iniciar servidor FTP de prueba"
    echo "  stop-server          Detener servidor FTP de prueba"
    echo "  run-sniffer [iface]  Ejecutar sniffer (default: lo)"
    echo "  generate-traffic     Generar tráfico FTP de prueba"
    echo "  full-test            Ejecutar prueba completa"
    echo "  help                 Mostrar esta ayuda"
    echo ""
    echo "Ejemplos:"
    echo "  ./test.sh check-deps"
    echo "  ./test.sh compile"
    echo "  ./test.sh start-server"
    echo "  sudo ./test.sh run-sniffer lo"
    echo "  ./test.sh generate-traffic"
    echo "  sudo ./test.sh full-test"
    echo ""
}

# Main
case "$1" in
    check-deps)
        check_dependencies
        ;;
    compile)
        compile_project
        ;;
    list-interfaces)
        list_interfaces
        ;;
    install-server)
        install_test_server
        ;;
    start-server)
        start_test_server
        echo ""
        print_info "Servidor ejecutándose. Para detenerlo:"
        print_info "./test.sh stop-server"
        ;;
    stop-server)
        stop_test_server
        ;;
    run-sniffer)
        run_sniffer "$2"
        ;;
    generate-traffic)
        generate_test_traffic
        ;;
    full-test)
        run_full_test
        ;;
    help|--help|-h)
        show_help
        ;;
    *)
        print_info "Script de pruebas para FTP Sniffer"
        echo ""
        show_help
        ;;
esac
