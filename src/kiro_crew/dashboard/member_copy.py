"""Copy for account forms served before the dashboard and its locale load."""

from kiro_crew.shared_crew import member_passwords, members

_EN = {
    "lang": "en",
    "login": "Sign in",
    "join": "Join this Crew",
    "username": "Username",
    "password": "Password",
    "repeat": "Repeat password",
    "create": "Create account",
    "invite": "This link was made for {name}.",
    "bad_request": "Something went wrong.",
    members.CODE_INVITE_INVALID: "This join link has expired or was already used. Ask the Crew owner for a new one.",
    members.CODE_USERNAME_TAKEN: "That username is taken.",
    members.CODE_MEMBER_LIMIT: "This Crew has no room for another member.",
    members.CODE_UNREADABLE: "The Crew cannot read its member list. Ask the Crew owner.",
    member_passwords.CODE_USERNAME_INVALID: "Usernames are 3 to 32 characters: a-z, 0-9, dot, dash or underscore.",
    member_passwords.CODE_PASSWORD_TOO_SHORT: (
        f"Passwords need at least {member_passwords.MIN_PASSWORD_CHARS} characters."
    ),
    member_passwords.CODE_PASSWORD_TOO_LONG: "That password is too long.",
    member_passwords.CODE_PASSWORD_WEAK: "That password is too easy to guess.",
    "password_mismatch": "The two passwords differ.",
    "bad_credentials": "Wrong username or password.",
    "throttled": "Too many attempts. Try again in a few minutes.",
}

_ZH = {
    "lang": "zh-CN",
    "login": "登录",
    "join": "加入此 Crew",
    "username": "用户名",
    "password": "密码",
    "repeat": "确认密码",
    "create": "创建账号",
    "invite": "此邀请链接仅供 {name} 使用。",
    "bad_request": "请求失败，请重试。",
    members.CODE_INVITE_INVALID: "邀请链接已过期或已使用，请联系管理员重新邀请。",
    members.CODE_USERNAME_TAKEN: "该用户名已被占用。",
    members.CODE_MEMBER_LIMIT: "此 Crew 已达到成员数量上限。",
    members.CODE_UNREADABLE: "无法读取成员列表，请联系管理员。",
    member_passwords.CODE_USERNAME_INVALID: "用户名需为 3 至 32 个字符，仅支持小写英文字母、数字、点、短横线和下划线。",
    member_passwords.CODE_PASSWORD_TOO_SHORT: f"密码至少需要 {member_passwords.MIN_PASSWORD_CHARS} 个字符。",
    member_passwords.CODE_PASSWORD_TOO_LONG: "密码过长。",
    member_passwords.CODE_PASSWORD_WEAK: "密码过于简单，请更换。",
    "password_mismatch": "两次输入的密码不一致。",
    "bad_credentials": "用户名或密码错误。",
    "throttled": "尝试次数过多，请稍后重试。",
}


def for_browser(header: str) -> dict[str, str]:
    """Pick the highest-weight supported browser language, preserving tie order."""
    best = 0.0
    selected = _EN
    for item in header.lower().split(","):
        tag, _, param = item.partition(";")
        language = tag.strip().split("-")[0]
        if language not in ("zh", "en", "*"):
            continue
        try:
            weight = float(param.strip().removeprefix("q=")) if param else 1.0
        except ValueError:
            continue
        if best < weight <= 1.0:
            best = weight
            selected = _ZH if language == "zh" else _EN
    return selected
