# zlib 1.2.12, unchanged. Sources are fetched into src/ by fetch_components.py (not in Git).
idf_component_register(
    SRCS "src/adler32.c" "src/compress.c" "src/crc32.c" "src/deflate.c" "src/infback.c"
         "src/inffast.c" "src/inflate.c" "src/inftrees.c" "src/trees.c" "src/uncompr.c" "src/zutil.c"
    INCLUDE_DIRS "src")
# third-party code as released: its warnings are not ours to fix
target_compile_options(${COMPONENT_LIB} PRIVATE -w)
