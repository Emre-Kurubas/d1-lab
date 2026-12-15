# Lab firmware (doc M1): an ESP32 application with planted, made-up secrets and old libraries.
cmake_minimum_required(VERSION 3.16)

# Build only main and what it needs: a smaller image and a shorter SBOM.
set(COMPONENTS main)
# A fixed version instead of `git describe`, so the image does not depend on the clone.
set(PROJECT_VER "1.0.0")

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(lab-fw)
