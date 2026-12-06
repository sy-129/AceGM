#!/usr/bin/env python3
# 把 avatar.png 转成 C 头文件里的 base64 字符串（超长字面量分段拼接）
import base64, os, sys

src = "avatar.png"
if not os.path.exists(src):
    sys.exit("avatar.png 不存在（先跑 sips）")

data = open(src, "rb").read()
b64 = base64.b64encode(data).decode("ascii")
parts = [b64[i:i+1800] for i in range(0, len(b64), 1800)]

with open("avatar_data.h", "w", encoding="utf-8") as f:
    f.write("// 自动生成，勿手改\n")
    f.write("// PNG %d 字节 -> base64 %d 字符，%d 段\n" % (len(data), len(b64), len(parts)))
    f.write("static NSString * const kAvatarB64 =\n")
    for p in parts:
        f.write('    @"%s"\n' % p)
    f.write("    ;\n")

print("avatar.png %d 字节 -> avatar_data.h %d 字符" % (len(data), len(b64)))
