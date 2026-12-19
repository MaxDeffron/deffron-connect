package diag

import (
	"regexp"
	"strings"
)

var versionPattern = regexp.MustCompile(`^(sing-box version )?v?[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,4}(-(alpha|beta|rc)\.?[0-9]{1,4})?$`)

func coreVersion(value string) string {
	if value == "не найден" || versionPattern.MatchString(value) {
		return value
	}
	return RedactedPlaceholder
}

func logLevel(value string) string {
	return known(strings.ToLower(value), "trace", "debug", "info", "warn", "warning", "error", "fatal", "panic")
}

// В сообщениях ядра, ОС и подписок могут встречаться произвольные имена,
// URL, пути и ключи. Экспортируем только готовые категории, без фрагментов строки.
var eventCategories = []struct {
	label string
	match *regexp.Regexp
}{
	{"нет серверов", regexp.MustCompile(`добавьте подписку|нет ни одного сервера`)},
	{"неподдерживаемый протокол", regexp.MustCompile(`неподдерживаемый протокол|unsupported protocol`)},
	{"sing-box check", regexp.MustCompile(`проверки конфига|sing-box check|decode config|unknown field`)},
	{"address already in use", regexp.MustCompile(`address already in use|only one usage|wsaeaddrinuse`)},
	{"permission denied", regexp.MustCompile(`permission denied|access is denied|operation not permitted|отказано в доступе|права админа`)},
	{"file not found", regexp.MustCompile(`no such file|cannot find the file|не удается найти указанный файл`)},
	{"no such host", regexp.MustCompile(`no such host|nxdomain`)},
	{"timeout", regexp.MustCompile(`timeout|timed out|deadline exceeded|таймаут`)},
	{"connection refused", regexp.MustCompile(`connection refused|actively refused`)},
	{"connection reset", regexp.MustCompile(`connection reset|forcibly closed`)},
	{"unreachable", regexp.MustCompile(`unreachable|no route to host`)},
	{"certificate", regexp.MustCompile(`certificate|x509`)},
	{"authentication failed", regexp.MustCompile(`authentication failed|unauthorized|forbidden`)},
	{"TLS", regexp.MustCompile(`\btls\b|handshake`)},
	{"DNS", regexp.MustCompile(`\bdns\b|\blookup\b|resolve domain`)},
	{"TUN", regexp.MustCompile(`\btun\b|wintun|utun[0-9]+`)},
	{"OpenVPN", regexp.MustCompile(`openvpn`)},
	{"service", regexp.MustCompile(`служб|демон|launchdaemon|\bservice\b`)},
	{"system proxy", regexp.MustCompile(`системный прокси|system proxy`)},
	{"self-heal", regexp.MustCompile(`self-heal`)},
	{"dry-run", regexp.MustCompile(`dry-run`)},
	{"core started", regexp.MustCompile(`sing-box запущено|sing-box started`)},
	{"core exited", regexp.MustCompile(`sing-box завершился|exit status`)},
	{"subscription update", regexp.MustCompile(`обновление подписки`)},
	{"dial TCP", regexp.MustCompile(`dial tcp`)},
	{"dial UDP", regexp.MustCompile(`dial udp`)},
	{"inbound", regexp.MustCompile(`\binbound\b`)},
	{"outbound", regexp.MustCompile(`\boutbound\b`)},
}

// SanitizeLogText описывает событие только фиксированными диагностическими метками.
func SanitizeLogText(text string) string {
	text = strings.ToLower(text)
	var labels []string
	for _, event := range eventCategories {
		if event.match.MatchString(text) {
			labels = append(labels, event.label)
		}
	}
	if len(labels) == 0 {
		return RedactedPlaceholder
	}
	return strings.Join(labels, ", ")
}
