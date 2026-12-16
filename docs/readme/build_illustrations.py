#!/usr/bin/env python3
"""Generate README illustrations for Siphon (terminal demo, flow diagram, framed screenshots).
Outputs to docs/readme/. Pure-stdlib, no external fonts."""
import base64, os, html

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
OUT = os.path.join(ROOT, 'docs', 'readme')
os.makedirs(OUT, exist_ok=True)

MONO = "ui-monospace, SFMono-Regular, 'SF Mono', Menlo, Consolas, 'Liberation Mono', monospace"
SANS = "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', 'Microsoft YaHei', Helvetica, Arial, sans-serif"

THEME = {
    'light': dict(bg='#FFFFFF', bar='#F5F5F7', edge='#D9D9DE', ink='#1D1D1F', mute='#86868B', dim='#A1A1A6',
                  bad='#C93A2E', bad_soft='#FBEAE8', ok='#1F8A4C', ok_soft='#E6F4EC', hand='#1D1D1F', hand_bg='#EDEDF0',
                  core='#1C1C1E', core_ink='#FFFFFF', core_mute='#A1A1A6', arrow='#8E8E93', shadow='rgba(0,0,0,.10)'),
    'dark': dict(bg='#161618', bar='#1E1E21', edge='#323236', ink='#F2F2F4', mute='#8E8E93', dim='#6C6C70',
                 bad='#FF6B60', bad_soft='#3A1D1B', ok='#4CD07D', ok_soft='#17301F', hand='#F2F2F4', hand_bg='#2A2A2E',
                 core='#F2F2F4', core_ink='#111113', core_mute='#5C5C61', arrow='#6C6C70', shadow='rgba(0,0,0,.5)'),
}

COPY = {
    'en': dict(
        without='Without Siphon', without_sub='the key is in the prompt, and verbose output echoes it straight back',
        with_='With Siphon', with_sub='the agent writes a handle; Siphon injects the key locally and redacts the echo',
        leaked='in the model’s context', safe='never in the model’s context',
        agent='AI agent', agent_sub=['Claude Code · Cursor', 'Codex · Antigravity'], agent_sees='sees only',
        core='Siphon', core_sub='local daemon · your machine',
        steps=['check policy & allowed domains', 'decrypt in memory', 'spawn directly, no shell', 'redact stdout / stderr'],
        proc='Your command', proc_sub='curl · psql · aws · …', proc_sees='receives the real secret',
        a1='handles only', a2='secret injected', a3='raw output', a4='redacted output',
        ipc='local IPC · 0600 socket / owner-only pipe'),
    'zh': dict(
        without='不用 Siphon', without_sub='密钥写进了提示词，详细输出又把它原样打印回来',
        with_='使用 Siphon', with_sub='Agent 只写引用名，Siphon 在本机注入密钥，并把回显替换掉',
        leaked='已进入模型上下文', safe='从未进入模型上下文',
        agent='AI Agent', agent_sub=['Claude Code · Cursor', 'Codex · Antigravity'], agent_sees='只看得到',
        core='Siphon', core_sub='本地守护进程 · 你的电脑',
        steps=['校验策略与允许的域名', '在内存中解密', '直接启动进程，不经过 shell', '实时脱敏 stdout / stderr'],
        proc='你的命令', proc_sub='curl · psql · aws · …', proc_sees='拿到真实密钥',
        a1='只传引用名', a2='注入密钥', a3='原始输出', a4='脱敏后的输出',
        ipc='本地 IPC · 0600 socket / 仅属主可用的命名管道'),
}

e = html.escape


def terminal(lang, mode):
    t, c = THEME[mode], COPY[lang]
    W, H = 880, 300
    x0 = 28
    def label(y, title, sub, color):
        return (f'<text x="{x0}" y="{y}" font-family="{e(SANS)}" font-size="12.5" fill="{t["mute"]}">'
                f'<tspan font-weight="600" fill="{color}">{e(title)}</tspan><tspan dx="8">{e(sub)}</tspan></text>')
    def line(y, parts):
        fw = ' font-weight="600"'
        spans = ''.join(f'<tspan fill="{col}"{fw if bold else ""}>{e(txt)}</tspan>' for txt, col, bold in parts)
        return f'<text x="{x0}" y="{y}" font-family="{e(MONO)}" font-size="13" xml:space="preserve">{spans}</text>'
    def tag(y, text, fg, bg):
        w = 14 + len(text) * (13 if lang == 'zh' else 6.6)
        return (f'<g><rect x="{W-28-w}" y="{y-15}" width="{w}" height="21" rx="10.5" fill="{bg}"/>'
                f'<text x="{W-28-w/2}" y="{y-0.5}" text-anchor="middle" font-family="{e(SANS)}" font-size="11.5" font-weight="500" fill="{fg}">{e(text)}</text></g>')
    I, M, D = t['ink'], t['mute'], t['dim']
    body = [
        label(72, c['without'], c['without_sub'], t['bad']),
        line(98, [('$ ', D, False), ('curl -v https://api.openai.com/v1/models -H "Authorization: Bearer ', I, False), ('sk-proj-8fK2mQx7…', t['bad'], False), ('"', I, False)]),
        line(120, [('> Authorization: Bearer ', M, False), ('sk-proj-8fK2mQx7Lr0vB3nW9yTe4Za91F', t['bad'], True)]),
        tag(120, c['leaked'], t['bad'], t['bad_soft']),
        f'<line x1="{x0}" y1="146" x2="{W-28}" y2="146" stroke="{t["edge"]}" stroke-dasharray="3 4"/>',
        label(176, c['with_'], c['with_sub'], t['ok']),
        line(202, [('$ ', D, False), ('siphon run -- ', I, True), ('curl -v https://api.openai.com/v1/models -H "Authorization: Bearer ', I, False), ('{{openai_7k4p2m}}', t['hand'], True), ('"', I, False)]),
        line(224, [('> Authorization: Bearer ', M, False), ('[REDACTED:openai_7k4p2m]', t['ok'], True)]),
        tag(224, c['safe'], t['ok'], t['ok_soft']),
        line(246, [('< HTTP/2 200', M, False)]),
        line(268, [('{"object": "list", "data": [ … ] }', M, False)]),
    ]
    dots = ''.join(f'<circle cx="{22+i*18}" cy="18" r="5.5" fill="{col}"/>' for i, col in enumerate(['#FF5F57', '#FEBC2E', '#28C840']))
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" role="img" aria-label="Siphon terminal demo">
  <rect x="0.5" y="0.5" width="{W-1}" height="{H-1}" rx="12" fill="{t['bg']}" stroke="{t['edge']}"/>
  <path d="M0.5 36V12.5a12 12 0 0 1 12-12h{W-25}a12 12 0 0 1 12 12V36z" fill="{t['bar']}"/>
  <line x1="0.5" y1="36" x2="{W-0.5}" y2="36" stroke="{t['edge']}"/>
  {dots}
  <text x="{W/2}" y="22.5" text-anchor="middle" font-family="{e(SANS)}" font-size="12" fill="{t['mute']}">zsh — agent session</text>
  {''.join(body)}
</svg>
'''


def flow(lang, mode):
    t, c = THEME[mode], COPY[lang]
    W, H = 880, 262
    A, B, C = (16, 222), (312, 578), (668, 864)
    top, bot = 44, 214
    def box(x1, x2, fill, stroke):
        return f'<rect x="{x1}" y="{top}" width="{x2-x1}" height="{bot-top}" rx="14" fill="{fill}" stroke="{stroke}"/>'
    def tx(x, y, s, size=13, col=None, weight=400, anchor='start', mono=False):
        return (f'<text x="{x}" y="{y}" text-anchor="{anchor}" font-family="{e(MONO if mono else SANS)}" font-size="{size}" '
                f'font-weight="{weight}" fill="{col or t["ink"]}">{e(s)}</text>')
    def chip(x, y, s, fg, bg, w):
        return (f'<rect x="{x}" y="{y-15}" width="{w}" height="22" rx="6" fill="{bg}"/>'
                f'<text x="{x+w/2}" y="{y}" text-anchor="middle" font-family="{e(MONO)}" font-size="11.5" fill="{fg}">{e(s)}</text>')
    def arrow(x1, x2, y, text, rev=False):
        head = (f'M{x2-7} {y-4.5}L{x2} {y}L{x2-7} {y+4.5}' if not rev else f'M{x1+7} {y-4.5}L{x1} {y}L{x1+7} {y+4.5}')
        return (f'<line x1="{x1+(6 if not rev else 2)}" y1="{y}" x2="{x2-(2 if not rev else 6)}" y2="{y}" stroke="{t["arrow"]}" stroke-width="1.4"/>'
                f'<path d="{head}" fill="none" stroke="{t["arrow"]}" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/>'
                + tx((x1+x2)/2, y-8, text, 10.5, t['mute'], 500, 'middle'))
    parts = [
        box(*A, t['bg'], t['edge']),
        tx(A[0]+18, top+30, c['agent'], 15, weight=600),
        tx(A[0]+18, top+50, c['agent_sub'][0], 10.5, t['mute']),
        tx(A[0]+18, top+64, c['agent_sub'][1], 10.5, t['mute']),
        tx(A[0]+18, top+94, c['agent_sees'], 11.5, t['mute']),
        chip(A[0]+18, top+118, '{{openai_7k4p2m}}', t['hand'], t['hand_bg'], 172),
        chip(A[0]+18, top+148, '[REDACTED:openai_7k4p2m]', t['ok'], t['ok_soft'], 172),

        box(*B, t['core'], t['core']),
        tx(B[0]+20, top+30, c['core'], 15, t['core_ink'], 600),
        tx(B[0]+20, top+50, c['core_sub'], 10.5, t['core_mute']),
    ]
    for i, s in enumerate(c['steps']):
        y = top + 84 + i * 26
        parts.append(f'<circle cx="{B[0]+29}" cy="{y-4}" r="9" fill="none" stroke="{t["core_mute"]}"/>')
        parts.append(tx(B[0]+29, y, str(i+1), 10.5, t['core_ink'], 600, 'middle'))
        parts.append(tx(B[0]+46, y, s, 12.5, t['core_ink']))
    parts += [
        box(*C, t['bg'], t['edge']),
        tx(C[0]+18, top+30, c['proc'], 15, weight=600),
        tx(C[0]+18, top+50, c['proc_sub'], 10.5, t['mute'], mono=True),
        tx(C[0]+18, top+94, c['proc_sees'], 11.5, t['mute']),
        chip(C[0]+18, top+118, 'sk-proj-8fK2mQx7…', t['bad'], t['bad_soft'], 158),
        arrow(A[1], B[0], 104, c['a1']),
        arrow(A[1], B[0], 166, c['a4'], rev=True),
        arrow(B[1], C[0], 104, c['a2']),
        arrow(B[1], C[0], 166, c['a3'], rev=True),
        tx((A[0]+C[1])/2, H-14, c['ipc'], 11, t['dim'], anchor='middle'),
    ]
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" role="img" aria-label="How Siphon works">
  {''.join(parts)}
</svg>
'''


def framed(png_name, mode, scale_w):
    path = os.path.join(ROOT, 'docs', 'screenshots', png_name)
    raw = open(path, 'rb').read()
    w = int.from_bytes(raw[16:20], 'big'); h = int.from_bytes(raw[20:24], 'big')
    pad = 20
    W, H = w + pad * 2, h + pad * 2 + 6
    edge = '#D9D9DE' if mode == 'light' else '#38383C'
    sh = '0.10' if mode == 'light' else '0.45'
    b64 = base64.b64encode(raw).decode()
    r = 12 if w > 600 else 14
    return f'''<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="{W}" height="{H}" viewBox="0 0 {W} {H}">
  <defs>
    <clipPath id="c"><rect x="{pad}" y="{pad}" width="{w}" height="{h}" rx="{r}"/></clipPath>
    <filter id="s" x="-10%" y="-10%" width="120%" height="130%"><feDropShadow dx="0" dy="6" stdDeviation="8" flood-color="#000" flood-opacity="{sh}"/></filter>
  </defs>
  <rect x="{pad}" y="{pad}" width="{w}" height="{h}" rx="{r}" fill="#000" filter="url(#s)"/>
  <image x="{pad}" y="{pad}" width="{w}" height="{h}" clip-path="url(#c)" xlink:href="data:image/png;base64,{b64}"/>
  <rect x="{pad+0.5}" y="{pad+0.5}" width="{w-1}" height="{h-1}" rx="{r-0.5}" fill="none" stroke="{edge}"/>
</svg>
'''


for lang in ('en', 'zh'):
    for mode in ('light', 'dark'):
        open(os.path.join(OUT, f'terminal-{lang}-{mode}.svg'), 'w').write(terminal(lang, mode))
        open(os.path.join(OUT, f'flow-{lang}-{mode}.svg'), 'w').write(flow(lang, mode))

for name, mode in [('main-light.png', 'light'), ('main-dark.png', 'dark'), ('create-item.png', 'light'), ('approval-popup.png', 'light')]:
    open(os.path.join(OUT, name.replace('.png', '.svg')), 'w').write(framed(name, mode, None))
print('ok', sorted(os.listdir(OUT)))
