package ha

import (
	"html/template"

	"github.com/ideonlab/connect/agent/edge"
)

// Panel is the management copy for a Home Assistant upstream.
func Panel() edge.Panel {
	return edge.Panel{
		Intro:     "Персональный HTTPS-адрес Home Assistant. Порты роутера, VPN и ручные сертификаты не нужны.",
		OpenLabel: "Открыть Home Assistant",
		RenderTrust: func(st edge.TrustStatus) template.HTML {
			return Render(st.State, st.IP, st.Message)
		},
	}
}
