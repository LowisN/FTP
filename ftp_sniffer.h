#ifndef FTP_SNIFFER_H
#define FTP_SNIFFER_H

#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/if_ether.h>
#include <stdbool.h>

// Tamaño de buffer para datos
#define MAX_BUFFER_SIZE 65536
#define MAX_SESSIONS 100
#define MAX_DATA_CONNECTIONS 100
#define MAX_FILENAME 256
#define MAX_COMMAND_SIZE 512
#define FTP_CONTROL_PORT 21

// Tipos de transferencia FTP
typedef enum {
    TYPE_UNKNOWN,
    TYPE_ASCII,
    TYPE_BINARY,
    TYPE_IMAGE
} FTPTransferType;

// Modos de conexión FTP
typedef enum {
    MODE_UNKNOWN,
    MODE_ACTIVE,
    MODE_PASSIVE
} FTPConnectionMode;

// Estado de la sesión FTP
typedef enum {
    STATE_IDLE,
    STATE_AUTHENTICATING,
    STATE_AUTHENTICATED,
    STATE_TRANSFERRING,
    STATE_COMPLETED,
    STATE_ERROR
} FTPSessionState;

// Estructura para direcciones IP y puerto
typedef struct {
    uint32_t ip;
    uint16_t port;
} NetworkAddress;

// Estructura para sesión de control FTP
typedef struct {
    NetworkAddress client;
    NetworkAddress server;
    FTPSessionState state;
    FTPTransferType transfer_type;
    FTPConnectionMode connection_mode;
    
    // Información de autenticación
    char username[64];
    
    // Información de comando actual
    char last_command[MAX_COMMAND_SIZE];
    char current_filename[MAX_FILENAME];
    
    // Para manejo de REST (reanudación)
    bool rest_pending;
    long rest_offset;
    
    // Timestamps
    time_t session_start;
    time_t last_activity;
    
    // Contadores
    int commands_sent;
    int responses_received;
    
    // Datos de conexión de datos esperada
    NetworkAddress expected_data_client;
    NetworkAddress expected_data_server;
    
    bool active;
} FTPControlSession;

// Estructura para conexión de datos FTP
typedef struct {
    NetworkAddress client;
    NetworkAddress server;
    
    // Vinculación con sesión de control
    int control_session_id;
    
    // Información del archivo
    char filename[MAX_FILENAME];
    FTPTransferType transfer_type;
    FTPConnectionMode connection_mode;
    
    // Datos del archivo
    unsigned char *data_buffer;
    size_t data_size;
    size_t data_capacity;
    
    // Información de reanudación
    bool is_resumed;
    long resume_offset;
    
    // Timestamps
    time_t transfer_start;
    time_t transfer_end;
    
    // Flags
    bool is_upload;
    bool transfer_complete;
    bool active;
    
    // Para reconstrucción TCP
    uint32_t expected_seq;
    bool seq_initialized;
} FTPDataConnection;

// Estructura para estadísticas generales
typedef struct {
    int total_sessions;
    int active_sessions;
    int completed_sessions;
    int failed_sessions;
    
    int total_transfers;
    int completed_transfers;
    int incomplete_transfers;
    int resumed_transfers;
    
    size_t total_bytes_transferred;
    
    int ascii_transfers;
    int binary_transfers;
    int active_mode_transfers;
    int passive_mode_transfers;
} FTPStatistics;

// Estructura principal del sniffer
typedef struct {
    pcap_t *handle;
    char *interface;
    char *filter_exp;
    
    FTPControlSession control_sessions[MAX_SESSIONS];
    FTPDataConnection data_connections[MAX_DATA_CONNECTIONS];
    
    FTPStatistics stats;
    
    bool verbose;
    bool save_files;
    char output_dir[256];
} FTPSniffer;

// Funciones principales
FTPSniffer* ftp_sniffer_create(const char *interface, const char *filter);
void ftp_sniffer_destroy(FTPSniffer *sniffer);
int ftp_sniffer_start(FTPSniffer *sniffer);
void ftp_sniffer_stop(FTPSniffer *sniffer);

// Funciones de callback
void packet_handler(u_char *user_data, const struct pcap_pkthdr *pkthdr, const u_char *packet);

// Funciones de procesamiento
void process_ftp_control(FTPSniffer *sniffer, NetworkAddress *src, NetworkAddress *dst, 
                         const char *payload, int payload_len, bool is_request);
void process_ftp_data(FTPSniffer *sniffer, NetworkAddress *src, NetworkAddress *dst,
                      const unsigned char *payload, int payload_len, uint32_t tcp_seq);

// Funciones de sesión de control
int find_control_session(FTPSniffer *sniffer, NetworkAddress *client, NetworkAddress *server);
int create_control_session(FTPSniffer *sniffer, NetworkAddress *client, NetworkAddress *server);
void update_control_session(FTPSniffer *sniffer, int session_id, const char *data, bool is_request);

// Funciones de conexión de datos
int find_data_connection(FTPSniffer *sniffer, NetworkAddress *src, NetworkAddress *dst);
int create_data_connection(FTPSniffer *sniffer, NetworkAddress *client, NetworkAddress *server, int control_session_id);
void update_data_connection(FTPSniffer *sniffer, int conn_id, const unsigned char *data, int len, uint32_t tcp_seq);
void close_data_connection(FTPSniffer *sniffer, int conn_id);

// Funciones de análisis de comandos FTP
void parse_ftp_command(FTPSniffer *sniffer, int session_id, const char *command);
void parse_ftp_response(FTPSniffer *sniffer, int session_id, const char *response);

// Funciones auxiliares
void extract_filename_from_command(const char *command, char *filename);
void parse_port_command(const char *command, NetworkAddress *addr);
void parse_pasv_response(const char *response, NetworkAddress *addr);
void save_transferred_file(FTPSniffer *sniffer, FTPDataConnection *conn);
const char* transfer_type_to_string(FTPTransferType type);
const char* connection_mode_to_string(FTPConnectionMode mode);
const char* session_state_to_string(FTPSessionState state);

// Funciones de reporte
void print_session_info(FTPControlSession *session);
void print_transfer_info(FTPDataConnection *conn);
void print_statistics(FTPSniffer *sniffer);

// Utilidades
char* ip_to_string(uint32_t ip);
void print_timestamp(time_t timestamp);
double calculate_transfer_time(time_t start, time_t end);

#endif // FTP_SNIFFER_H
