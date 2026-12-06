#!/bin/bash
set -e
SDK=$(xcrun --sdk iphoneos --show-sdk-path)
xcrun --sdk iphoneos clang -arch arm64 -dynamiclib -fobjc-arc -O2 \
  -isysroot "$SDK" -miphoneos-version-min=15.0 \
  -framework UIKit -framework Foundation \
            -framework CoreGraphics \
  -install_name @executable_path/Frameworks/AceGM.dylib \
  AceGM.m -o AceGM.dylib
ls -lh AceGM.dylib
