#include <string.h>
#include "esp_log.h"
#include "net.h"

static const char *TAG = "net";

/* Kept in globals, as a real stack keeps its configuration. */
const char *volatile g_wifi_password;
const char *volatile g_tls_key;
const char *volatile g_tls_ca;
const char *volatile g_http_header;

void wifi_connect(const char *ssid, const char *password)
{
    g_wifi_password = password;
    ESP_LOGI(TAG, "connecting to %s", ssid);
}

void tls_set_credentials(const char *key_pem, const char *ca_pem)
{
    g_tls_key = key_pem;
    g_tls_ca = ca_pem;
    ESP_LOGI(TAG, "TLS key %u bytes, CA %u bytes", (unsigned)strlen(key_pem), (unsigned)strlen(ca_pem));
}

void http_set_header(const char *header)
{
    g_http_header = header;
    ESP_LOGI(TAG, "HTTP header set (%u bytes)", (unsigned)strlen(header));
}
