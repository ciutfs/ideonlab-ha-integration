# Third-Party Notices

IdeonLab Connect includes unmodified third-party open-source components.
They remain the property of their original authors and are governed by
their own licenses, reproduced in the [`licenses/`](licenses/) directory.
The table covers every third-party module compiled into the native Go
agent (`go list -deps ./agent`), at the exact versions pinned by
`go/go.mod` / `go/go.sum` and distributed in release binaries.

The Mozilla Public License 2.0 (hashicorp/yamux) is file-level copyleft:
the corresponding source is available from the upstream repository at the
pinned version, and the license text is included here.

| Module | Version | License | Copyright |
| --- | --- | --- | --- |
| github.com/beorn7/perks | v1.0.1 | [MIT](licenses/github.com_beorn7_perks.LICENSE) | Copyright (C) 2013 Blake Mizerany |
| github.com/cenkalti/backoff/v5 | v5.0.3 | [MIT](licenses/github.com_cenkalti_backoff_v5.LICENSE) | Copyright (c) 2014 Cenk Altı |
| github.com/cespare/xxhash/v2 | v2.3.0 | [MIT](licenses/github.com_cespare_xxhash_v2.LICENSE) | Copyright (c) 2016 Caleb Spare |
| github.com/go-acme/lego/v4 | v4.34.0 | [MIT](licenses/github.com_go-acme_lego_v4.LICENSE) | Copyright (c) 2017-2024 Ludovic Fernandez Copyright (c) 2015-2017 Sebastian Erhart |
| github.com/go-jose/go-jose/v4 | v4.1.4 | [Apache-2.0](licenses/github.com_go-jose_go-jose_v4.LICENSE) |  |
| github.com/google/uuid | v1.6.0 | [BSD-3-Clause](licenses/github.com_google_uuid.LICENSE) | Copyright (c) 2009,2014 Google Inc. All rights reserved. |
| github.com/hashicorp/yamux | v0.1.2 | [MPL-2.0](licenses/github.com_hashicorp_yamux.LICENSE) | Copyright (c) 2014 HashiCorp, Inc. |
| github.com/jackc/pgpassfile | v1.0.0 | [MIT](licenses/github.com_jackc_pgpassfile.LICENSE) | Copyright (c) 2019 Jack Christensen |
| github.com/jackc/pgservicefile | v0.0.0-20240606120523-5a60cdf6a761 | [MIT](licenses/github.com_jackc_pgservicefile.LICENSE) | Copyright (c) 2020 Jack Christensen |
| github.com/jackc/pgx/v5 | v5.9.2 | [MIT](licenses/github.com_jackc_pgx_v5.LICENSE) | Copyright (c) 2013-2021 Jack Christensen |
| github.com/miekg/dns | v1.1.72 | [BSD-3-Clause](licenses/github.com_miekg_dns.LICENSE) | Copyright (c) 2009, The Go Authors. Extensions copyright (c) 2011, Miek Gieben. |
| github.com/munnerz/goautoneg | v0.0.0-20191010083416-a7dc8b61c822 | [BSD-3-Clause](licenses/github.com_munnerz_goautoneg.LICENSE) | Copyright (c) 2011, Open Knowledge Foundation Ltd. |
| github.com/pires/go-proxyproto | v0.8.1 | [Apache-2.0](licenses/github.com_pires_go-proxyproto.LICENSE) | Copyright 2016 Paulo Pires |
| github.com/prometheus/client_golang | v1.21.1 | [Apache-2.0](licenses/github.com_prometheus_client_golang.LICENSE) | Copyright 2012-2015 The Prometheus Authors Copyright 2013-2015 Blake Mizerany, Björn Rabenstein Copyright 2010 The Go Authors |
| github.com/prometheus/client_model | v0.6.1 | [Apache-2.0](licenses/github.com_prometheus_client_model.LICENSE) | Copyright 2012-2015 The Prometheus Authors |
| github.com/prometheus/common | v0.62.0 | [Apache-2.0](licenses/github.com_prometheus_common.LICENSE) | Copyright 2015 The Prometheus Authors |
| golang.org/x/crypto | v0.59.0 | [BSD-3-Clause](licenses/golang.org_x_crypto.LICENSE) | Copyright 2009 The Go Authors. |
| golang.org/x/net | v0.62.0 | [BSD-3-Clause](licenses/golang.org_x_net.LICENSE) | Copyright 2009 The Go Authors. |
| golang.org/x/sys | v0.50.0 | [BSD-3-Clause](licenses/golang.org_x_sys.LICENSE) | Copyright 2009 The Go Authors. |
| golang.org/x/term | v0.48.0 | [BSD-3-Clause](licenses/golang.org_x_term.LICENSE) | Copyright 2009 The Go Authors. |
| golang.org/x/text | v0.44.0 | [BSD-3-Clause](licenses/golang.org_x_text.LICENSE) | Copyright 2009 The Go Authors. |
| google.golang.org/protobuf | v1.36.11 | [BSD-3-Clause](licenses/google.golang.org_protobuf.LICENSE) | Copyright (c) 2018 The Go Authors. All rights reserved. |

Home Assistant itself is a separate Apache-2.0 project; this integration
only uses its public Python APIs and does not bundle Home Assistant code.
