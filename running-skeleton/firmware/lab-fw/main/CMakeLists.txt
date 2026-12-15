# config_default.json, device_key.pem, ca_cert.pem and secrets.h are written by gen_secrets.py
# (made-up values, not in Git). EMBED_TXTFILES stores each file in the image as text.
idf_component_register(
    SRCS "main.c" "net.c"
    INCLUDE_DIRS "."
    PRIV_REQUIRES zlib cjson expat log
    EMBED_TXTFILES "config_default.json" "device_key.pem" "ca_cert.pem")
