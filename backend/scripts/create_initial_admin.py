#!/usr/bin/env python3
"""创建初始管理员（随机一次性口令，只打印一次）。

背景：初始口令曾以已知明文写死在初始化 SQL / README 里，全新
部署先对外开放、管理员未及时首登时，任何人可用公开口令登录
改密接管 sys_admin。现在初始化 SQL 不再种管理员账号，部署时
由本脚本生成随机口令创建，打印一次后不落任何文件；首次登录
仍强制改密（must_change_password=1），随机口令用完即失效。

用法（backend 目录下，.env 已配好数据库连接）：
    venv/bin/python scripts/create_initial_admin.py
    INITIAL_ADMIN_PASSWORD='<自选强口令>' venv/bin/python scripts/create_initial_admin.py

已有任何用户时拒绝执行（不重置、不覆盖存量账号），退出码 2。
自选口令须满足密码策略（至少 8 位、含字母和数字、非常见弱口令）。

--if-empty（Docker Compose init 服务用）：已有用户时打印跳过
并退出 0，使每次 compose up 都能安全重跑 init；users 为空才
创建。--init-db：先 create_all 建缺失表（Compose 全新库还没有
users 表时用；只建表不补列，存量库结构仍靠 SQL 迁移）。
"""
import os
import secrets
import string
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))


def generate_initial_password(length: int = 20) -> str:
    """随机口令：字母+数字，保证同时含字母与数字（过密码策略）。"""
    alphabet = string.ascii_letters + string.digits
    while True:
        password = "".join(secrets.choice(alphabet) for _ in range(length))
        if any(c.isalpha() for c in password) and any(c.isdigit() for c in password):
            return password


def create_initial_admin(db, username: str = "admin", password: str = None):
    """users 表为空时创建初始管理员，返回 (user, 明文口令)。

    已有用户抛 RuntimeError——本脚本只用于首装，绝不重置存量
    账号口令（那会把管理员锁在门外或给攻击者开后门）。
    """
    from passlib.context import CryptContext

    from app.core.policy import validate_password_strength
    from app.models.user import User

    if db.query(User).first() is not None:
        raise RuntimeError("users 表已有账号，拒绝创建初始管理员（不重置存量账号）")
    if password:
        validate_password_strength(password)
    else:
        password = generate_initial_password()
    user = User(
        username=username,
        password_hash=CryptContext(
            schemes=["bcrypt"], deprecated="auto").hash(password),
        nickname="管理员",
        role="sys_admin",
        is_active=True,
        must_change_password=True,
        login_count=0,
        error_count=0,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user, password


def main(argv=None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="创建初始管理员（随机一次性口令）")
    parser.add_argument("--if-empty", action="store_true",
                        help="已有用户时跳过并退出 0（Compose init 重跑安全）")
    parser.add_argument("--init-db", action="store_true",
                        help="先 create_all 建缺失表再创建（全新库用）")
    args = parser.parse_args(argv)

    from app.models.base import SessionLocal

    if args.init_db:
        from app.models.base import init_db
        init_db()

    username = os.environ.get("INITIAL_ADMIN_USERNAME", "admin").strip() or "admin"
    password = os.environ.get("INITIAL_ADMIN_PASSWORD") or None
    db = SessionLocal()
    try:
        user, plain = create_initial_admin(db, username=username,
                                           password=password)
    except RuntimeError as exc:
        if args.if_empty:
            print(f"ℹ️ {exc}，--if-empty 跳过（不重置存量账号）")
            return 0
        print(f"❌ {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"❌ INITIAL_ADMIN_PASSWORD 不满足密码策略：{exc}",
              file=sys.stderr)
        return 2
    finally:
        db.close()
    print("=" * 60)
    print("初始管理员已创建（随机一次性口令，只打印这一次，请立即保存）：")
    print(f"  账号：{user.username}")
    print(f"  初始口令：{plain}")
    print("首次登录强制改密，改密后此口令失效；改密完成前请勿把")
    print("平台对外开放（Cloudflare/公网）。")
    print("=" * 60)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
