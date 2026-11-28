package ha

import (
	"bytes"
	"html/template"
)

// Render provides static instructions, without dialing or probing Home Assistant.
func Render(_, ip, message string) template.HTML {
	var b bytes.Buffer
	_ = guidance.Execute(&b, struct{ IP, Message string }{ip, message})
	return template.HTML(b.String())
}

var guidance = template.Must(template.New("proxy").Parse(`<p>{{.Message}}</p>
<p>Автоматические HTTP/TCP-проверки Home Assistant отключены. Статус туннеля не подтверждает доступность HA.</p>
{{if .IP}}<p>Адрес агента: <code>{{.IP}}/32</code></p>{{end}}
<p>В HTTP-настройках HA включите X-Forwarded-For и добавьте только адрес агента в trusted_proxies.
Для Custom Integration это 127.0.0.1. Не добавляйте широкие сети или адрес агента в trusted_networks.
Не отключайте авторизацию. Настройки HA интеграция не изменяет.</p>`))
