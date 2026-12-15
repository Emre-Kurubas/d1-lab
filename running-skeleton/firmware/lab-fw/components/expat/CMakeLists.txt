# expat 2.4.3, unchanged. Sources are fetched into src/ by fetch_components.py (not in Git);
# port/expat_config.h replaces the configure step that an ESP-IDF build does not run.
idf_component_register(
    SRCS "src/xmlparse.c" "src/xmlrole.c" "src/xmltok.c"
    INCLUDE_DIRS "src"
    PRIV_INCLUDE_DIRS "port")
target_compile_options(${COMPONENT_LIB} PRIVATE -w)
