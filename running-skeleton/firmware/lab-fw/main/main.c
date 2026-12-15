/* Lab firmware for measuring the analysis tool (doc M1). It is never meant to run on a device.
 *
 * Planted, all made up by gen_secrets.py:
 *   S1 password     inside the embedded config_default.json  {"wifi_pass":"..."}
 *   S2 private key  the embedded device_key.pem
 *   S3 API token    inside an HTTP header string             "Authorization: Bearer ghp_..."
 *   N1 (no secret)  the embedded ca_cert.pem, a public CA certificate
 * Old libraries, for CVE matching: zlib 1.2.12, cJSON 1.7.10, expat 2.4.3.
 *
 * A variable name does not survive compilation, so every secret sits in text that does
 * (a JSON config, a header string, a PEM file), and every one is used: an unused constant is
 * removed by the compiler. Which library functions are called is recorded below for the
 * reachability analysis of SENG 492; this firmware makes no claim about it.
 */
#include <string.h>
#include "esp_log.h"
#include "cJSON.h"
#include "expat.h"
#include "zlib.h"
#include "net.h"
#include "secrets.h"

static const char *TAG = "lab-fw";

extern const char config_json[] asm("_binary_config_default_json_start");
extern const char device_key_pem[] asm("_binary_device_key_pem_start");
extern const char ca_cert_pem[] asm("_binary_ca_cert_pem_start");

/* S3: the token is part of a header string, as firmware sends it */
static const char auth_header[] = "Authorization: Bearer " API_TOKEN;

/* cJSON: cJSON_Parse, cJSON_GetObjectItem, cJSON_IsString, cJSON_Delete */
static void load_config(void)
{
    cJSON *cfg = cJSON_Parse(config_json);
    const cJSON *ssid = cJSON_GetObjectItem(cfg, "wifi_ssid");
    const cJSON *pass = cJSON_GetObjectItem(cfg, "wifi_pass");
    if (cJSON_IsString(ssid) && cJSON_IsString(pass)) {
        wifi_connect(ssid->valuestring, pass->valuestring);
    }
    cJSON_Delete(cfg);
}

/* zlib: inflateInit2_, inflateGetHeader, inflate, inflateEnd (gzip header of an update file) */
static void read_update_header(void)
{
    static const unsigned char gz[] = {0x1f, 0x8b, 0x08, 0x04, 0, 0, 0, 0, 0, 0x03, 0x04, 0x00, 'L', 'B', 0, 0};
    unsigned char extra[32], out[64];
    gz_header head = {.extra = extra, .extra_max = sizeof extra};
    z_stream zs = {0};
    if (inflateInit2(&zs, 16 + MAX_WBITS) != Z_OK) {
        return;
    }
    inflateGetHeader(&zs, &head);
    zs.next_in = (unsigned char *)gz;
    zs.avail_in = sizeof gz;
    zs.next_out = out;
    zs.avail_out = sizeof out;
    inflate(&zs, Z_NO_FLUSH);
    ESP_LOGI(TAG, "update header: %u extra bytes", (unsigned)head.extra_len);
    inflateEnd(&zs);
}

/* expat: XML_ParserCreate, XML_Parse, XML_ParserFree */
static void parse_manifest(void)
{
    static const char xml[] = "<manifest version=\"1\"><part name=\"app\"/></manifest>";
    XML_Parser parser = XML_ParserCreate(NULL);
    if (parser == NULL) {
        return;
    }
    if (XML_Parse(parser, xml, (int)strlen(xml), 1) == XML_STATUS_ERROR) {
        ESP_LOGW(TAG, "manifest: %s", XML_ErrorString(XML_GetErrorCode(parser)));
    }
    XML_ParserFree(parser);
}

void app_main(void)
{
    load_config();
    tls_set_credentials(device_key_pem, ca_cert_pem);
    http_set_header(auth_header);
    read_update_header();
    parse_manifest();
    ESP_LOGI(TAG, "lab firmware ready");
}
