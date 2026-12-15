# cJSON 1.7.10, unchanged. Sources are fetched into src/ by fetch_components.py (not in Git).
idf_component_register(
    SRCS "src/cJSON.c"
    INCLUDE_DIRS "src")
target_compile_options(${COMPONENT_LIB} PRIVATE -w)
