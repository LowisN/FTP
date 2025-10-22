#include "ftp_sniffer.h"
#include <signal.h>
#include <getopt.h>
#include <unistd.h>
#include <sys/stat.h>

// Variable global para el sniffer
static FTPSniffer *g_sniffer = NULL;

// Manejador de señales
void signal_handler(int signum) {
    printf("\n\n[!] Señal recibida: %d. Deteniendo sniffer...\n", signum);
    
    if (g_sniffer) {
        ftp_sniffer_stop(g_sniffer);
        print_statistics(g_sniffer);
        
        // Mostrar sesiones activas
        printf("\n[*] Sesiones de control activas:\n");
        for (int i = 0; i < MAX_SESSIONS; i++) {
            if (g_sniffer->control_sessions[i].active) {
                print_session_info(&g_sniffer->control_sessions[i]);
            }
        }
        
        // Mostrar transferencias incompletas
        printf("\n[*] Transferencias de datos incompletas:\n");
        for (int i = 0; i < MAX_DATA_CONNECTIONS; i++) {
            if (g_sniffer->data_connections[i].active && 
                !g_sniffer->data_connections[i].transfer_complete) {
                printf("\nTransferencia #%d (INCOMPLETA):\n", i);
                print_transfer_info(&g_sniffer->data_connections[i]);
                g_sniffer->stats.incomplete_transfers++;
            }
        }
        
        ftp_sniffer_destroy(g_sniffer);
        g_sniffer = NULL;
    }
    
    exit(0);
}

void print_usage(const char *program_name) {
    printf("FTP Sniffer - Herramienta de análisis de tráfico FTP\n");
    printf("Captura, analiza y reconstruye sesiones FTP con detección de modos y comandos\n\n");
    printf("Uso: %s [opciones]\n\n", program_name);
    printf("Opciones:\n");
    printf("  -i, --interface <interfaz>    Interfaz de red a monitorear (default: any)\n");
    printf("  -f, --filter <filtro>         Filtro BPF personalizado (default: tcp port 21 or tcp)\n");
    printf("  -o, --output <directorio>     Directorio para guardar archivos capturados\n");
    printf("                                (default: ./ftp_captured_files)\n");
    printf("  -s, --save                    Guardar archivos transferidos (default: activado)\n");
    printf("  -n, --no-save                 No guardar archivos transferidos\n");
    printf("  -v, --verbose                 Modo verbose (default: activado)\n");
    printf("  -q, --quiet                   Modo silencioso\n");
    printf("  -h, --help                    Mostrar esta ayuda\n");
    printf("  -l, --list                    Listar interfaces disponibles\n");
    printf("\n");
    printf("Ejemplos:\n");
    printf("  %s -i eth0                                    # Capturar en eth0\n", program_name);
    printf("  %s -i wlan0 -v                               # Capturar en wlan0 (verbose)\n", program_name);
    printf("  %s -i any -o /tmp/ftp_files                  # Guardar en /tmp/ftp_files\n", program_name);
    printf("  %s -i eth0 -f \"tcp port 21\"                 # Solo tráfico de control FTP\n", program_name);
    printf("  %s -i eth0 -n                                # No guardar archivos\n", program_name);
    printf("\n");
    printf("Características:\n");
    printf("  ✓ Detección de sesiones FTP (control y datos)\n");
    printf("  ✓ Reconstrucción de archivos transferidos\n");
    printf("  ✓ Análisis de comandos FTP (USER, PASS, RETR, STOR, REST, etc.)\n");
    printf("  ✓ Clasificación de modos: ASCII/BINARY\n");
    printf("  ✓ Clasificación de conexiones: ACTIVE/PASSIVE\n");
    printf("  ✓ Detección de transferencias reanudadas (REST)\n");
    printf("  ✓ Detección de transferencias incompletas\n");
    printf("  ✓ Metadatos: comandos, tamaños, tiempos, velocidades\n");
    printf("  ✓ Estadísticas completas de sesiones y transferencias\n");
    printf("\n");
    printf("Nota: Este programa requiere privilegios de administrador (sudo) para\n");
    printf("      capturar paquetes en modo promiscuo.\n");
    printf("\n");
}

void list_interfaces() {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_if_t *alldevs, *device;
    
    printf("Interfaces de red disponibles:\n\n");
    
    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        fprintf(stderr, "Error al buscar interfaces: %s\n", errbuf);
        return;
    }
    
    int i = 0;
    for (device = alldevs; device != NULL; device = device->next) {
        printf("[%d] %s", i++, device->name);
        
        if (device->description) {
            printf(" - %s", device->description);
        }
        
        printf("\n");
        
        // Mostrar direcciones
        pcap_addr_t *addr;
        for (addr = device->addresses; addr != NULL; addr = addr->next) {
            if (addr->addr && addr->addr->sa_family == AF_INET) {
                struct sockaddr_in *addr_in = (struct sockaddr_in*)addr->addr;
                printf("    IP: %s\n", inet_ntoa(addr_in->sin_addr));
            }
        }
        
        printf("\n");
    }
    
    pcap_freealldevs(alldevs);
}

void print_banner() {
    printf("\n");
    printf("╔══════════════════════════════════════════════════════════╗\n");
    printf("║                    FTP SNIFFER v1.0                     ║\n");
    printf("║         Herramienta de Análisis de Tráfico FTP          ║\n");
    printf("║                                                          ║\n");
    printf("║  Características:                                        ║\n");
    printf("║  • Captura sesiones FTP (control + datos)               ║\n");
    printf("║  • Reconstrucción de archivos transferidos              ║\n");
    printf("║  • Detección de modos: ASCII/BINARY                     ║\n");
    printf("║  • Detección de conexiones: ACTIVE/PASSIVE              ║\n");
    printf("║  • Soporte para reanudación (REST)                      ║\n");
    printf("║  • Análisis de comandos y respuestas FTP                ║\n");
    printf("╚══════════════════════════════════════════════════════════╝\n");
    printf("\n");
}

int main(int argc, char *argv[]) {
    char *interface = NULL;
    char *filter = NULL;
    char *output_dir = NULL;
    bool save_files = true;
    bool verbose = true;
    
    // Opciones de línea de comandos
    static struct option long_options[] = {
        {"interface", required_argument, 0, 'i'},
        {"filter", required_argument, 0, 'f'},
        {"output", required_argument, 0, 'o'},
        {"save", no_argument, 0, 's'},
        {"no-save", no_argument, 0, 'n'},
        {"verbose", no_argument, 0, 'v'},
        {"quiet", no_argument, 0, 'q'},
        {"help", no_argument, 0, 'h'},
        {"list", no_argument, 0, 'l'},
        {0, 0, 0, 0}
    };
    
    int option_index = 0;
    int c;
    
    while ((c = getopt_long(argc, argv, "i:f:o:snvqhl", long_options, &option_index)) != -1) {
        switch (c) {
            case 'i':
                interface = optarg;
                break;
            case 'f':
                filter = optarg;
                break;
            case 'o':
                output_dir = optarg;
                break;
            case 's':
                save_files = true;
                break;
            case 'n':
                save_files = false;
                break;
            case 'v':
                verbose = true;
                break;
            case 'q':
                verbose = false;
                break;
            case 'h':
                print_usage(argv[0]);
                return 0;
            case 'l':
                list_interfaces();
                return 0;
            case '?':
                print_usage(argv[0]);
                return 1;
            default:
                abort();
        }
    }
    
    // Verificar privilegios
    if (geteuid() != 0) {
        fprintf(stderr, "[!] Error: Este programa requiere privilegios de administrador.\n");
        fprintf(stderr, "    Ejecuta con: sudo %s [opciones]\n", argv[0]);
        fprintf(stderr, "    O consulta GUIA_SIN_SUDO.md para alternativas.\n\n");
        return 1;
    }
    
    // Mostrar banner
    print_banner();
    
    // Crear sniffer
    g_sniffer = ftp_sniffer_create(interface, filter);
    if (!g_sniffer) {
        fprintf(stderr, "Error al crear el sniffer\n");
        return 1;
    }
    
    // Configurar opciones
    g_sniffer->verbose = verbose;
    g_sniffer->save_files = save_files;
    
    if (output_dir) {
        strncpy(g_sniffer->output_dir, output_dir, sizeof(g_sniffer->output_dir) - 1);
        mkdir(g_sniffer->output_dir, 0755);
    }
    
    // Configurar manejadores de señales
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    // Iniciar captura
    int result = ftp_sniffer_start(g_sniffer);
    
    // Limpieza (solo se alcanza si pcap_loop termina sin señal)
    if (result == 0) {
        print_statistics(g_sniffer);
    }
    
    ftp_sniffer_destroy(g_sniffer);
    
    return result;
}
