/* expat 2.4.3 configuration for the ESP32 (what `./configure` would write). */
#ifndef EXPAT_CONFIG_H
#define EXPAT_CONFIG_H

#define BYTEORDER 1234            /* Xtensa LX6 is little-endian */
#define HAVE_FCNTL_H 1
#define HAVE_STDINT_H 1
#define HAVE_STDLIB_H 1
#define HAVE_STRING_H 1
#define HAVE_SYS_TYPES_H 1
#define HAVE_UNISTD_H 1
#define STDC_HEADERS 1

#define XML_CONTEXT_BYTES 1024
#define XML_DTD 1
#define XML_NS 1
/* No getrandom() or arc4random() here: the hash salt comes from the time and the pid. */
#define XML_POOR_ENTROPY 1

#endif
