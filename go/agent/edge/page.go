package edge

import "html/template"

var pageTmpl = template.Must(template.New("page").Parse(`<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>IdeonLab Connect</title>
{{if .Base}}<base href="{{.Base}}">{{end}}
<style>
:root { color-scheme: light dark; }
body { margin: 0; font: 16px/1.45 system-ui, sans-serif; background: #f4f6f8; color: #17202a; }
main { max-width: 40rem; margin: 0 auto; padding: 1.5rem; }
h1 { font-size: 1.6rem; margin: 0 0 .4rem; }
h2 { font-size: 1.1rem; margin: 1.6rem 0 .6rem; }
p { margin: .4rem 0; }
.card { background: #fff; border: 1px solid #d8dee6; border-radius: 12px; padding: 1rem 1.1rem; margin: .8rem 0; }
label { display: block; font-weight: 600; margin-bottom: .3rem; }
input[type=text] { width: 100%; box-sizing: border-box; padding: .6rem .7rem; border: 1px solid #b7c0cc; border-radius: 8px; font: inherit; }
button, .btn { display: inline-block; margin: .4rem .4rem .4rem 0; padding: .55rem .9rem; border-radius: 8px; border: 0; background: #0b6e4f; color: #fff; font: inherit; text-decoration: none; cursor: pointer; }
button.secondary { background: #405064; }
button.warn { background: #8d2f2f; }
.mark { margin: 0 0 .6rem; }
.muted { color: #526070; }
ol { margin: .4rem 0 .4rem 1.2rem; padding: 0; }
.err { color: #8d2f2f; }
code, .url { font-family: ui-monospace, monospace; word-break: break-all; }
pre { white-space: pre-wrap; word-break: break-word; background: #101418; color: #e8eef5; padding: .8rem; border-radius: 8px; }
a { color: #0b6e4f; }
</style>
</head>
<body>
<main>
{{if .ShowLogs}}
<h1>Журнал</h1>
<p class="muted">Секреты из журнала убраны. Содержимое запросов Home Assistant сюда не попадает.</p>
<pre>{{range .Logs}}{{.}}
{{end}}</pre>
<p><a href="./">Назад</a></p>
{{else}}
<p class="mark" aria-hidden="true"><svg width="48" height="48" viewBox="0 0 48 48" xmlns="http://www.w3.org/2000/svg"><rect width="48" height="48" rx="12" fill="#0b6e4f"/><path d="M14 24h20M28 16l8 8-8 8" fill="none" stroke="#fff" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/></svg></p>
<h1>IdeonLab Connect</h1>
<p>{{.Intro}}</p>
{{if .Error}}<p class="err">{{.Error}}</p>{{end}}
{{if not .Snap.Enrolled}}
<section class="card">
<h2>Подключение</h2>
<p>Введите одноразовый код из личного кабинета.</p>
<form method="post" action="enroll" autocomplete="off">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label for="code">Код подключения</label>
<input id="code" name="code" type="text" autocomplete="off" spellcheck="false" autocapitalize="off" required>
<p><button type="submit">Подключить</button></p>
</form>
<p><a href="{{.Cabinet}}">Личный кабинет IdeonLab</a></p>
</section>
{{else}}
<section class="card">
<h2>Контроллер</h2>
<p>Состояние: <strong>{{.TunnelLabel}}</strong></p>
<p>Адрес: <span class="url" id="url">{{.Snap.URL}}</span></p>
<p>
{{if .Snap.URL}}<a class="btn" href="{{.Snap.URL}}" target="_blank" rel="noopener">{{.OpenLabel}}</a>{{end}}
<button type="button" class="secondary" id="copy">Скопировать адрес</button>
</p>
<p>Версия агента: {{.Snap.Version}}</p>
<p>Сертификат: {{.Snap.CertificateState}}{{if .Snap.CertificateExpires}} до {{.Snap.CertificateExpires.Format "2006-01-02 15:04 UTC"}}{{end}}</p>
{{if .Snap.LastConnected}}<p>Последнее подключение: {{.Snap.LastConnected.Format "2006-01-02 15:04:05 UTC"}}</p>{{end}}
<p>Локальный сервис: {{.Snap.Upstream}}</p>
{{if .Snap.LastError}}<p class="err">{{.Snap.LastError}}{{if .Snap.LastErrorCode}} ({{.Snap.LastErrorCode}}){{end}}</p>{{end}}
</section>
<section class="card">
<h2>Настройки</h2>
<form method="post" action="reconnect"><input type="hidden" name="csrf" value="{{.CSRF}}"><button type="submit">Переподключить</button></form>
<form method="post" action="disable"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="secondary" type="submit">Отключить</button></form>
<form method="post" action="reset">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label><input type="checkbox" name="confirm" value="reset" required> Удалить учётные данные и подключить заново</label>
<button class="warn" type="submit">Сбросить регистрацию</button>
</form>
<p><a href="logs">Диагностика и журнал</a></p>
</section>
{{if .TrustHTML}}
<section class="card">
<h2>Доверенный прокси</h2>
{{.TrustHTML}}
</section>
{{end}}
{{end}}
{{end}}
</main>
<script>
var copy = document.getElementById("copy");
if (copy) copy.onclick = function () {
  var el = document.getElementById("url");
  if (el && navigator.clipboard) navigator.clipboard.writeText(el.textContent || "");
};
</script>
</body>
</html>
`))
