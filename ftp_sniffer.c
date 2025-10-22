#include "ftp_sniffer.h"
#include <ctype.h>
#include <unistd.h>
#include <sys/stat.h>
#include <errno.h>

// Variables globales para señales
static FTPSniffer *global_sniffer = NULL;

// ==================== FUNCIONES DE UTILIDAD ====================

char* ip_to_string(uint32_t ip) {
    static char buffer[INET_ADDRSTRLEN];
    struct in_addr addr;
    addr.s_addr = ip;
    inet_ntop(AF_INET, &addr, buffer, INET_ADDRSTRLEN);
    return buffer;
}

void print_timestamp(time_t timestamp) {
    char buffer[26];
    struct tm *tm_info = localtime(&timestamp);
    strftime(buffer, 26, "%Y-%m-%d %H:%M:%S", tm_info);
    printf("%s", buffer);
}

double calculate_transfer_time(time_t start, time_t end) {
    return difftime(end, start);
}

const char* transfer_type_to_string(FTPTransferType type) {
    switch(type) {
        case TYPE_ASCII: return "ASCII";
        case TYPE_BINARY: return "BINARY";
        case TYPE_IMAGE: return "IMAGE";
        default: return "UNKNOWN";
    }
}

const char* connection_mode_to_string(FTPConnectionMode mode) {
    switch(mode) {
        case MODE_ACTIVE: return "ACTIVE";
        case MODE_PASSIVE: return "PASSIVE";
        default: return "UNKNOWN";
    }
}

const char* session_state_to_string(FTPSessionState state) {
    switch(state) {
        case STATE_IDLE: return "IDLE";
        case STATE_AUTHENTICATING: return "AUTHENTICATING";
        case STATE_AUTHENTICATED: return "AUTHENTICATED";
        case STATE_TRANSFERRING: return "TRANSFERRING";
        case STATE_COMPLETED: return "COMPLETED";
        case STATE_ERROR: return "ERROR";
        default: return "UNKNOWN";
    }
}

// ==================== CREACIÓN Y DESTRUCCIÓN ====================

FTPSniffer* ftp_sniffer_create(const char *interface, const char *filter) {
    FTPSniffer *sniffer = (FTPSniffer*)calloc(1, sizeof(FTPSniffer));
    if (!sniffer) {
        fprintf(stderr, "Error: No se pudo asignar memoria para el sniffer\n");
        return NULL;
    }
    
    sniffer->interface = strdup(interface ? interface : "any");
    sniffer->filter_exp = strdup(filter ? filter : "tcp port 21 or tcp");
    sniffer->verbose = true;
    sniffer->save_files = true;
    strcpy(sniffer->output_dir, "./ftp_captured_files");
    
    // Crear directorio de salida
    mkdir(sniffer->output_dir, 0755);
    
    // Inicializar sesiones
    for (int i = 0; i < MAX_SESSIONS; i++) {
        sniffer->control_sessions[i].active = false;
    }
    
    for (int i = 0; i < MAX_DATA_CONNECTIONS; i++) {
        sniffer->data_connections[i].active = false;
    }
    
    memset(&sniffer->stats, 0, sizeof(FTPStatistics));
    
    return sniffer;
}

void ftp_sniffer_destroy(FTPSniffer *sniffer) {
    if (!sniffer) return;
    
    if (sniffer->handle) {
        pcap_close(sniffer->handle);
    }
    
    // Liberar buffers de datos
    for (int i = 0; i < MAX_DATA_CONNECTIONS; i++) {
        if (sniffer->data_connections[i].data_buffer) {
            free(sniffer->data_connections[i].data_buffer);
        }
    }
    
    free(sniffer->interface);
    free(sniffer->filter_exp);
    free(sniffer);
}

// ==================== FUNCIONES DE SESIÓN DE CONTROL ====================

int find_control_session(FTPSniffer *sniffer, NetworkAddress *client, NetworkAddress *server) {
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (!sniffer->control_sessions[i].active) continue;
        
        FTPControlSession *session = &sniffer->control_sessions[i];
        
        // Verificar coincidencia bidireccional
        if ((session->client.ip == client->ip && session->client.port == client->port &&
             session->server.ip == server->ip && session->server.port == server->port) ||
            (session->client.ip == server->ip && session->client.port == server->port &&
             session->server.ip == client->ip && session->server.port == client->port)) {
            return i;
        }
    }
    return -1;
}

int create_control_session(FTPSniffer *sniffer, NetworkAddress *client, NetworkAddress *server) {
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (!sniffer->control_sessions[i].active) {
            FTPControlSession *session = &sniffer->control_sessions[i];
            memset(session, 0, sizeof(FTPControlSession));
            
            session->client = *client;
            session->server = *server;
            session->state = STATE_IDLE;
            session->transfer_type = TYPE_BINARY; // Por defecto
            session->connection_mode = MODE_UNKNOWN;
            session->session_start = time(NULL);
            session->last_activity = time(NULL);
            session->active = true;
            
            sniffer->stats.total_sessions++;
            sniffer->stats.active_sessions++;
            
            if (sniffer->verbose) {
                printf("\n[+] Nueva sesión FTP de control #%d\n", i);
                printf("    Cliente: %s:%d\n", ip_to_string(client->ip), ntohs(client->port));
                printf("    Servidor: %s:%d\n", ip_to_string(server->ip), ntohs(server->port));
            }
            
            return i;
        }
    }
    return -1;
}

// ==================== FUNCIONES DE CONEXIÓN DE DATOS ====================

int find_data_connection(FTPSniffer *sniffer, NetworkAddress *src, NetworkAddress *dst) {
    for (int i = 0; i < MAX_DATA_CONNECTIONS; i++) {
        if (!sniffer->data_connections[i].active) continue;
        
        FTPDataConnection *conn = &sniffer->data_connections[i];
        
        // Verificar coincidencia bidireccional
        if ((conn->client.ip == src->ip && conn->client.port == src->port &&
             conn->server.ip == dst->ip && conn->server.port == dst->port) ||
            (conn->client.ip == dst->ip && conn->client.port == dst->port &&
             conn->server.ip == src->ip && conn->server.port == src->port)) {
            return i;
        }
    }
    
    // Buscar conexión esperada (para modo activo/pasivo)
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (!sniffer->control_sessions[i].active) continue;
        
        FTPControlSession *session = &sniffer->control_sessions[i];
        
        // Verificar si coincide con una conexión esperada
        if (session->expected_data_client.port != 0 || session->expected_data_server.port != 0) {
            bool match = false;
            
            if (session->connection_mode == MODE_ACTIVE) {
                // En modo activo, el servidor se conecta al cliente
                if (dst->ip == session->expected_data_client.ip && 
                    dst->port == session->expected_data_client.port) {
                    match = true;
                }
            } else if (session->connection_mode == MODE_PASSIVE) {
                // En modo pasivo, el cliente se conecta al servidor
                if (dst->ip == session->expected_data_server.ip && 
                    dst->port == session->expected_data_server.port) {
                    match = true;
                }
            }
            
            if (match) {
                // Crear nueva conexión de datos
                return create_data_connection(sniffer, src, dst, i);
            }
        }
    }
    
    return -1;
}

int create_data_connection(FTPSniffer *sniffer, NetworkAddress *client, NetworkAddress *server, int control_session_id) {
    for (int i = 0; i < MAX_DATA_CONNECTIONS; i++) {
        if (!sniffer->data_connections[i].active) {
            FTPDataConnection *conn = &sniffer->data_connections[i];
            memset(conn, 0, sizeof(FTPDataConnection));
            
            conn->client = *client;
            conn->server = *server;
            conn->control_session_id = control_session_id;
            conn->transfer_start = time(NULL);
            conn->active = true;
            
            // Copiar información de la sesión de control
            if (control_session_id >= 0 && control_session_id < MAX_SESSIONS) {
                FTPControlSession *session = &sniffer->control_sessions[control_session_id];
                strcpy(conn->filename, session->current_filename);
                conn->transfer_type = session->transfer_type;
                conn->connection_mode = session->connection_mode;
                
                if (session->rest_pending) {
                    conn->is_resumed = true;
                    conn->resume_offset = session->rest_offset;
                    session->rest_pending = false;
                }
                
                // Determinar si es upload o download
                if (strncmp(session->last_command, "STOR", 4) == 0 ||
                    strncmp(session->last_command, "APPE", 4) == 0) {
                    conn->is_upload = true;
                } else {
                    conn->is_upload = false;
                }
            }
            
            // Inicializar buffer
            conn->data_capacity = 1024 * 1024; // 1MB inicial
            conn->data_buffer = (unsigned char*)malloc(conn->data_capacity);
            conn->data_size = 0;
            
            sniffer->stats.total_transfers++;
            
            if (sniffer->verbose) {
                printf("\n[+] Nueva conexión de datos FTP #%d\n", i);
                printf("    Cliente: %s:%d\n", ip_to_string(client->ip), ntohs(client->port));
                printf("    Servidor: %s:%d\n", ip_to_string(server->ip), ntohs(server->port));
                printf("    Archivo: %s\n", conn->filename);
                printf("    Tipo: %s\n", transfer_type_to_string(conn->transfer_type));
                printf("    Modo: %s\n", connection_mode_to_string(conn->connection_mode));
                printf("    Dirección: %s\n", conn->is_upload ? "UPLOAD" : "DOWNLOAD");
                if (conn->is_resumed) {
                    printf("    Reanudación desde: %ld bytes\n", conn->resume_offset);
                }
            }
            
            return i;
        }
    }
    return -1;
}

void update_data_connection(FTPSniffer *sniffer, int conn_id, const unsigned char *data, int len, uint32_t tcp_seq) {
    if (conn_id < 0 || conn_id >= MAX_DATA_CONNECTIONS) return;
    
    FTPDataConnection *conn = &sniffer->data_connections[conn_id];
    if (!conn->active) return;
    
    // Inicializar secuencia TCP
    if (!conn->seq_initialized) {
        conn->expected_seq = tcp_seq + len;
        conn->seq_initialized = true;
    } else {
        // Verificar orden de paquetes
        if (tcp_seq != conn->expected_seq) {
            if (sniffer->verbose) {
                printf("[!] Paquete fuera de orden en conexión #%d (esperado: %u, recibido: %u)\n", 
                       conn_id, conn->expected_seq, tcp_seq);
            }
            // TODO: Implementar reordenamiento de paquetes
        }
        conn->expected_seq = tcp_seq + len;
    }
    
    // Expandir buffer si es necesario
    if (conn->data_size + len > conn->data_capacity) {
        conn->data_capacity = (conn->data_size + len) * 2;
        conn->data_buffer = (unsigned char*)realloc(conn->data_buffer, conn->data_capacity);
    }
    
    // Copiar datos
    memcpy(conn->data_buffer + conn->data_size, data, len);
    conn->data_size += len;
    
    sniffer->stats.total_bytes_transferred += len;
    
    if (sniffer->verbose && conn->data_size % (100 * 1024) == 0) {
        printf("[*] Conexión #%d: %zu KB transferidos\n", conn_id, conn->data_size / 1024);
    }
}

void close_data_connection(FTPSniffer *sniffer, int conn_id) {
    if (conn_id < 0 || conn_id >= MAX_DATA_CONNECTIONS) return;
    
    FTPDataConnection *conn = &sniffer->data_connections[conn_id];
    if (!conn->active) return;
    
    conn->transfer_end = time(NULL);
    conn->transfer_complete = true;
    
    // Actualizar estadísticas
    sniffer->stats.completed_transfers++;
    
    if (conn->is_resumed) {
        sniffer->stats.resumed_transfers++;
    }
    
    if (conn->transfer_type == TYPE_ASCII) {
        sniffer->stats.ascii_transfers++;
    } else if (conn->transfer_type == TYPE_BINARY || conn->transfer_type == TYPE_IMAGE) {
        sniffer->stats.binary_transfers++;
    }
    
    if (conn->connection_mode == MODE_ACTIVE) {
        sniffer->stats.active_mode_transfers++;
    } else if (conn->connection_mode == MODE_PASSIVE) {
        sniffer->stats.passive_mode_transfers++;
    }
    
    if (sniffer->verbose) {
        printf("\n[✓] Transferencia completada #%d\n", conn_id);
        print_transfer_info(conn);
    }
    
    // Guardar archivo si está habilitado
    if (sniffer->save_files && conn->data_size > 0) {
        save_transferred_file(sniffer, conn);
    }
    
    conn->active = false;
}

// ==================== ANÁLISIS DE COMANDOS FTP ====================

void extract_filename_from_command(const char *command, char *filename) {
    const char *space = strchr(command, ' ');
    if (space) {
        space++; // Saltar el espacio
        // Copiar hasta el final o hasta \r\n
        int i = 0;
        while (space[i] && space[i] != '\r' && space[i] != '\n' && i < MAX_FILENAME - 1) {
            filename[i] = space[i];
            i++;
        }
        filename[i] = '\0';
    } else {
        filename[0] = '\0';
    }
}

void parse_port_command(const char *command, NetworkAddress *addr) {
    // Formato: PORT h1,h2,h3,h4,p1,p2
    const char *data = strchr(command, ' ');
    if (!data) return;
    data++;
    
    int h1, h2, h3, h4, p1, p2;
    if (sscanf(data, "%d,%d,%d,%d,%d,%d", &h1, &h2, &h3, &h4, &p1, &p2) == 6) {
        addr->ip = htonl((h1 << 24) | (h2 << 16) | (h3 << 8) | h4);
        addr->port = htons((p1 << 8) | p2);
    }
}

void parse_pasv_response(const char *response, NetworkAddress *addr) {
    // Formato: 227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)
    const char *start = strchr(response, '(');
    if (!start) return;
    start++;
    
    int h1, h2, h3, h4, p1, p2;
    if (sscanf(start, "%d,%d,%d,%d,%d,%d", &h1, &h2, &h3, &h4, &p1, &p2) == 6) {
        addr->ip = htonl((h1 << 24) | (h2 << 16) | (h3 << 8) | h4);
        addr->port = htons((p1 << 8) | p2);
    }
}

void parse_ftp_command(FTPSniffer *sniffer, int session_id, const char *command) {
    if (session_id < 0 || session_id >= MAX_SESSIONS) return;
    
    FTPControlSession *session = &sniffer->control_sessions[session_id];
    strcpy(session->last_command, command);
    session->last_activity = time(NULL);
    session->commands_sent++;
    
    if (sniffer->verbose) {
        printf("[→] Comando: %s", command);
    }
    
    // USER comando
    if (strncmp(command, "USER ", 5) == 0) {
        session->state = STATE_AUTHENTICATING;
        extract_filename_from_command(command, session->username);
    }
    // PASS comando
    else if (strncmp(command, "PASS ", 5) == 0) {
        session->state = STATE_AUTHENTICATING;
    }
    // TYPE comando (ASCII/BINARY)
    else if (strncmp(command, "TYPE ", 5) == 0) {
        char type = command[5];
        if (type == 'A') {
            session->transfer_type = TYPE_ASCII;
        } else if (type == 'I') {
            session->transfer_type = TYPE_BINARY;
        }
    }
    // PORT comando (modo activo)
    else if (strncmp(command, "PORT ", 5) == 0) {
        session->connection_mode = MODE_ACTIVE;
        parse_port_command(command, &session->expected_data_client);
    }
    // PASV comando (modo pasivo)
    else if (strncmp(command, "PASV", 4) == 0) {
        session->connection_mode = MODE_PASSIVE;
    }
    // REST comando (reanudación)
    else if (strncmp(command, "REST ", 5) == 0) {
        session->rest_pending = true;
        sscanf(command + 5, "%ld", &session->rest_offset);
        if (sniffer->verbose) {
            printf("    [!] Reanudación solicitada desde byte %ld\n", session->rest_offset);
        }
    }
    // RETR comando (descarga)
    else if (strncmp(command, "RETR ", 5) == 0) {
        session->state = STATE_TRANSFERRING;
        extract_filename_from_command(command, session->current_filename);
    }
    // STOR comando (subida)
    else if (strncmp(command, "STOR ", 5) == 0) {
        session->state = STATE_TRANSFERRING;
        extract_filename_from_command(command, session->current_filename);
    }
    // APPE comando (append)
    else if (strncmp(command, "APPE ", 5) == 0) {
        session->state = STATE_TRANSFERRING;
        extract_filename_from_command(command, session->current_filename);
    }
    // QUIT comando
    else if (strncmp(command, "QUIT", 4) == 0) {
        session->state = STATE_COMPLETED;
    }
}

void parse_ftp_response(FTPSniffer *sniffer, int session_id, const char *response) {
    if (session_id < 0 || session_id >= MAX_SESSIONS) return;
    
    FTPControlSession *session = &sniffer->control_sessions[session_id];
    session->last_activity = time(NULL);
    session->responses_received++;
    
    if (sniffer->verbose) {
        printf("[←] Respuesta: %s", response);
    }
    
    // Extraer código de respuesta
    int code = 0;
    sscanf(response, "%d", &code);
    
    // 230 - Login successful
    if (code == 230) {
        session->state = STATE_AUTHENTICATED;
        if (sniffer->verbose) {
            printf("    [✓] Usuario autenticado: %s\n", session->username);
        }
    }
    // 227 - Entering Passive Mode
    else if (code == 227) {
        parse_pasv_response(response, &session->expected_data_server);
        if (sniffer->verbose) {
            printf("    [i] Modo pasivo: %s:%d\n", 
                   ip_to_string(session->expected_data_server.ip),
                   ntohs(session->expected_data_server.port));
        }
    }
    // 150 - Opening data connection
    else if (code == 150) {
        session->state = STATE_TRANSFERRING;
    }
    // 226 - Transfer complete
    else if (code == 226) {
        session->state = STATE_AUTHENTICATED;
        session->current_filename[0] = '\0';
    }
    // 350 - Restart position accepted
    else if (code == 350) {
        if (sniffer->verbose) {
            printf("    [✓] Posición de reanudación aceptada\n");
        }
    }
    // Errores
    else if (code >= 400 && code < 600) {
        session->state = STATE_ERROR;
        sniffer->stats.failed_sessions++;
    }
}

// ==================== PROCESAMIENTO DE PAQUETES ====================

void process_ftp_control(FTPSniffer *sniffer, NetworkAddress *src, NetworkAddress *dst, 
                         const char *payload, int payload_len, bool is_request __attribute__((unused))) {
    
    // Buscar o crear sesión
    int session_id = find_control_session(sniffer, src, dst);
    
    if (session_id == -1) {
        // Nueva sesión (solo si es hacia puerto 21)
        if (ntohs(dst->port) == FTP_CONTROL_PORT || ntohs(src->port) == FTP_CONTROL_PORT) {
            NetworkAddress client, server;
            if (ntohs(dst->port) == FTP_CONTROL_PORT) {
                client = *src;
                server = *dst;
            } else {
                client = *dst;
                server = *src;
            }
            session_id = create_control_session(sniffer, &client, &server);
        } else {
            return;
        }
    }
    
    if (session_id == -1) return;
    
    // Procesar comandos/respuestas línea por línea
    char *line_start = (char*)payload;
    char *line_end;
    
    while (line_start < payload + payload_len) {
        line_end = strstr(line_start, "\r\n");
        if (!line_end) {
            line_end = (char*)(payload + payload_len);
        }
        
        int line_len = line_end - line_start;
        if (line_len > 0 && line_len < MAX_COMMAND_SIZE) {
            char line[MAX_COMMAND_SIZE];
            memcpy(line, line_start, line_len);
            line[line_len] = '\0';
            
            // Determinar si es comando (cliente) o respuesta (servidor)
            if (ntohs(src->port) != FTP_CONTROL_PORT) {
                // Cliente envía comando
                parse_ftp_command(sniffer, session_id, line);
            } else {
                // Servidor envía respuesta
                parse_ftp_response(sniffer, session_id, line);
            }
        }
        
        if (line_end >= payload + payload_len) break;
        line_start = line_end + 2; // Saltar \r\n
    }
}

void process_ftp_data(FTPSniffer *sniffer, NetworkAddress *src, NetworkAddress *dst,
                      const unsigned char *payload, int payload_len, uint32_t tcp_seq) {
    
    int conn_id = find_data_connection(sniffer, src, dst);
    
    if (conn_id != -1) {
        update_data_connection(sniffer, conn_id, payload, payload_len, tcp_seq);
    }
}

void save_transferred_file(FTPSniffer *sniffer, FTPDataConnection *conn) {
    if (!conn->data_buffer || conn->data_size == 0) return;
    
    char filepath[512];
    snprintf(filepath, sizeof(filepath), "%s/%s", sniffer->output_dir, conn->filename);
    
    // Crear nombre único si el archivo existe
    if (access(filepath, F_OK) == 0) {
        snprintf(filepath, sizeof(filepath), "%s/%ld_%s", 
                 sniffer->output_dir, time(NULL), conn->filename);
    }
    
    FILE *f = fopen(filepath, "wb");
    if (f) {
        fwrite(conn->data_buffer, 1, conn->data_size, f);
        fclose(f);
        
        if (sniffer->verbose) {
            printf("[💾] Archivo guardado: %s (%zu bytes)\n", filepath, conn->data_size);
        }
    } else {
        fprintf(stderr, "[!] Error al guardar archivo: %s\n", strerror(errno));
    }
}

// ==================== CALLBACK DE PAQUETES ====================

void packet_handler(u_char *user_data, const struct pcap_pkthdr *pkthdr, const u_char *packet) {
    FTPSniffer *sniffer = (FTPSniffer*)user_data;
    
    // Parsear cabeceras Ethernet
    struct ether_header *eth_header = (struct ether_header*)packet;
    
    // Verificar si es IPv4
    if (ntohs(eth_header->ether_type) != ETHERTYPE_IP) {
        return;
    }
    
    // Parsear cabecera IP
    struct ip *ip_header = (struct ip*)(packet + sizeof(struct ether_header));
    int ip_header_len = ip_header->ip_hl * 4;
    
    // Verificar si es TCP
    if (ip_header->ip_p != IPPROTO_TCP) {
        return;
    }
    
    // Parsear cabecera TCP
    struct tcphdr *tcp_header = (struct tcphdr*)((u_char*)ip_header + ip_header_len);
    int tcp_header_len = tcp_header->th_off * 4;
    
    // Calcular payload
    int total_header_len = sizeof(struct ether_header) + ip_header_len + tcp_header_len;
    int payload_len = pkthdr->len - total_header_len;
    
    if (payload_len <= 0) {
        // Verificar FIN flag para cerrar conexiones de datos
        if (tcp_header->th_flags & TH_FIN) {
            NetworkAddress src, dst;
            src.ip = ip_header->ip_src.s_addr;
            src.port = tcp_header->th_sport;
            dst.ip = ip_header->ip_dst.s_addr;
            dst.port = tcp_header->th_dport;
            
            int conn_id = find_data_connection(sniffer, &src, &dst);
            if (conn_id != -1) {
                close_data_connection(sniffer, conn_id);
            }
        }
        return;
    }
    
    const unsigned char *payload = packet + total_header_len;
    
    // Construir direcciones
    NetworkAddress src, dst;
    src.ip = ip_header->ip_src.s_addr;
    src.port = tcp_header->th_sport;
    dst.ip = ip_header->ip_dst.s_addr;
    dst.port = tcp_header->th_dport;
    
    uint32_t tcp_seq = ntohl(tcp_header->th_seq);
    
    // Determinar si es control o datos
    if (ntohs(src.port) == FTP_CONTROL_PORT || ntohs(dst.port) == FTP_CONTROL_PORT) {
        // Tráfico de control FTP
        process_ftp_control(sniffer, &src, &dst, (const char*)payload, payload_len, 
                           ntohs(dst.port) == FTP_CONTROL_PORT);
    } else {
        // Posible tráfico de datos FTP
        process_ftp_data(sniffer, &src, &dst, payload, payload_len, tcp_seq);
    }
}

// ==================== INICIO Y PARADA DEL SNIFFER ====================

int ftp_sniffer_start(FTPSniffer *sniffer) {
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;
    bpf_u_int32 net, mask;
    
    printf("[*] Iniciando FTP Sniffer...\n");
    printf("[*] Interfaz: %s\n", sniffer->interface);
    printf("[*] Filtro: %s\n", sniffer->filter_exp);
    printf("[*] Directorio de salida: %s\n", sniffer->output_dir);
    printf("\n");
    
    // Obtener información de red
    if (pcap_lookupnet(sniffer->interface, &net, &mask, errbuf) == -1) {
        fprintf(stderr, "Advertencia: No se pudo obtener la máscara de red: %s\n", errbuf);
        net = 0;
        mask = 0;
    }
    
    // Abrir dispositivo
    sniffer->handle = pcap_open_live(sniffer->interface, MAX_BUFFER_SIZE, 1, 1000, errbuf);
    if (!sniffer->handle) {
        fprintf(stderr, "Error al abrir dispositivo: %s\n", errbuf);
        return -1;
    }
    
    // Compilar filtro
    if (pcap_compile(sniffer->handle, &fp, sniffer->filter_exp, 0, net) == -1) {
        fprintf(stderr, "Error al compilar filtro: %s\n", pcap_geterr(sniffer->handle));
        return -1;
    }
    
    // Aplicar filtro
    if (pcap_setfilter(sniffer->handle, &fp) == -1) {
        fprintf(stderr, "Error al aplicar filtro: %s\n", pcap_geterr(sniffer->handle));
        return -1;
    }
    
    printf("[✓] Sniffer iniciado. Capturando paquetes...\n");
    printf("    Presione Ctrl+C para detener\n\n");
    
    global_sniffer = sniffer;
    
    // Iniciar captura
    pcap_loop(sniffer->handle, -1, packet_handler, (u_char*)sniffer);
    
    return 0;
}

void ftp_sniffer_stop(FTPSniffer *sniffer) {
    if (sniffer && sniffer->handle) {
        pcap_breakloop(sniffer->handle);
    }
}

// ==================== FUNCIONES DE REPORTE ====================

void print_session_info(FTPControlSession *session) {
    printf("\n=== Sesión de Control FTP ===\n");
    printf("Cliente: %s:%d\n", ip_to_string(session->client.ip), ntohs(session->client.port));
    printf("Servidor: %s:%d\n", ip_to_string(session->server.ip), ntohs(session->server.port));
    printf("Usuario: %s\n", session->username);
    printf("Estado: %s\n", session_state_to_string(session->state));
    printf("Tipo de transferencia: %s\n", transfer_type_to_string(session->transfer_type));
    printf("Modo de conexión: %s\n", connection_mode_to_string(session->connection_mode));
    printf("Comandos enviados: %d\n", session->commands_sent);
    printf("Respuestas recibidas: %d\n", session->responses_received);
    printf("Inicio de sesión: ");
    print_timestamp(session->session_start);
    printf("\nÚltima actividad: ");
    print_timestamp(session->last_activity);
    printf("\n");
}

void print_transfer_info(FTPDataConnection *conn) {
    printf("=== Información de Transferencia ===\n");
    printf("Archivo: %s\n", conn->filename);
    printf("Tipo: %s\n", transfer_type_to_string(conn->transfer_type));
    printf("Modo: %s\n", connection_mode_to_string(conn->connection_mode));
    printf("Dirección: %s\n", conn->is_upload ? "UPLOAD (STOR)" : "DOWNLOAD (RETR)");
    printf("Tamaño: %zu bytes (%.2f KB / %.2f MB)\n", 
           conn->data_size, 
           conn->data_size / 1024.0, 
           conn->data_size / (1024.0 * 1024.0));
    
    if (conn->is_resumed) {
        printf("Reanudado desde: %ld bytes\n", conn->resume_offset);
    }
    
    double transfer_time = calculate_transfer_time(conn->transfer_start, conn->transfer_end);
    printf("Tiempo de transferencia: %.2f segundos\n", transfer_time);
    
    if (transfer_time > 0) {
        double speed = conn->data_size / transfer_time;
        printf("Velocidad promedio: %.2f KB/s (%.2f Mbps)\n", 
               speed / 1024.0,
               (speed * 8) / (1024.0 * 1024.0));
    }
    
    printf("Estado: %s\n", conn->transfer_complete ? "COMPLETO" : "INCOMPLETO");
    printf("\n");
}

void print_statistics(FTPSniffer *sniffer) {
    printf("\n");
    printf("╔════════════════════════════════════════════╗\n");
    printf("║     ESTADÍSTICAS DEL SNIFFER FTP          ║\n");
    printf("╠════════════════════════════════════════════╣\n");
    printf("║ SESIONES:                                  ║\n");
    printf("║   Total de sesiones: %-21d ║\n", sniffer->stats.total_sessions);
    printf("║   Sesiones activas: %-22d ║\n", sniffer->stats.active_sessions);
    printf("║   Sesiones completadas: %-18d ║\n", sniffer->stats.completed_sessions);
    printf("║   Sesiones fallidas: %-21d ║\n", sniffer->stats.failed_sessions);
    printf("║                                            ║\n");
    printf("║ TRANSFERENCIAS:                            ║\n");
    printf("║   Total de transferencias: %-15d ║\n", sniffer->stats.total_transfers);
    printf("║   Transferencias completadas: %-12d ║\n", sniffer->stats.completed_transfers);
    printf("║   Transferencias incompletas: %-12d ║\n", sniffer->stats.incomplete_transfers);
    printf("║   Transferencias reanudadas: %-13d ║\n", sniffer->stats.resumed_transfers);
    printf("║                                            ║\n");
    printf("║ TIPOS Y MODOS:                             ║\n");
    printf("║   Transferencias ASCII: %-18d ║\n", sniffer->stats.ascii_transfers);
    printf("║   Transferencias BINARY: %-17d ║\n", sniffer->stats.binary_transfers);
    printf("║   Modo ACTIVE: %-27d ║\n", sniffer->stats.active_mode_transfers);
    printf("║   Modo PASSIVE: %-26d ║\n", sniffer->stats.passive_mode_transfers);
    printf("║                                            ║\n");
    printf("║ DATOS:                                     ║\n");
    printf("║   Total bytes transferidos: %-14zu ║\n", sniffer->stats.total_bytes_transferred);
    printf("║   (%.2f MB)                        ║\n", 
           sniffer->stats.total_bytes_transferred / (1024.0 * 1024.0));
    printf("╚════════════════════════════════════════════╝\n");
    printf("\n");
}
