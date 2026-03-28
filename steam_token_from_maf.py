import hmac
import hashlib
import base64
import time
import struct
import json
import os

def generate_steam_token_from_maf(maf_file_path):
    """从 .mafile 文件生成 Steam 令牌"""
    # 1. 校验文件是否存在
    if not os.path.exists(maf_file_path):
        return f"错误：.mafile 文件不存在，请检查路径：{maf_file_path}"
    
    try:
        # 2. 解析 .mafile 提取 shared_secret
        with open(maf_file_path, 'r', encoding='utf-8') as f:
            maf_data = json.load(f)
        
        shared_secret = maf_data.get('shared_secret')
        if not shared_secret:
            return "错误：.mafile 中未找到 shared_secret，确认是 Steam++ 导出的有效文件"
        
        # 3. TOTP 算法生成令牌
        secret = base64.b64decode(shared_secret)
        timestamp = int(time.time()) // 30
        msg = struct.pack('>Q', timestamp)
        hmac_hash = hmac.new(secret, msg, hashlib.sha1).digest()
        offset = hmac_hash[-1] & 0x0f
        code = struct.unpack('>I', hmac_hash[offset:offset+4])[0] & 0x7fffffff
        chars = '23456789BCDFGHJKMNPQRTVWXY'
        steam_code = ''
        for _ in range(5):
            steam_code += chars[code % len(chars)]
            code //= len(chars)
        
        return f"Steam 令牌（30 秒有效）：{steam_code}\n 来源 .mafile：{maf_file_path}"
    
    except Exception as e:
        return f"错误：运行失败 - {str(e)}"

if __name__ == "__main__":
    # 替换为你的 .mafile 路径（可修改为自定义路径）
    MAFILE_PATH = "./steam_account.mafile"
    result = generate_steam_token_from_maf(MAFILE_PATH)
    print(result)
    input("令牌已生成，按回车键关闭窗口...")
