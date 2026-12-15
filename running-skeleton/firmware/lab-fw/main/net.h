#pragma once

/* A stand-in for a network stack. It lives in its own file so the compiler cannot see that the
 * strings handed to it are never sent, and must keep them in the image. */
void wifi_connect(const char *ssid, const char *password);
void tls_set_credentials(const char *key_pem, const char *ca_pem);
void http_set_header(const char *header);
