package app

import (
	"cmp"
	"slices"
	"strings"
	"sync"
	"unicode"

	"golang.org/x/text/language"

	"myvpn/internal/configgen"
	"myvpn/internal/model"
)

func countryWords(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return !unicode.IsLetter(r) && r != '.' })
}

// Only use the subscription label, never a DNS lookup or the server's TLD.
// x/text supplies ISO codes. Common English and Russian subscription names
// are listed here explicitly so other locale dictionaries are not linked.
var countryLabels = sync.OnceValue(func() map[string]string {
	labels := make(map[string]string)
	for _, r := range language.Supported.Regions() {
		if !r.IsCountry() || r.IsPrivateUse() {
			continue
		}
		code := r.Canonicalize().String()
		labels[r.String()] = code
		if iso := r.ISO3(); iso != "ZZZ" {
			labels[iso] = code
		}
	}
	for code, names := range map[string]string{
		"AE": "United Arab Emirates|UAE|ОАЭ", "AM": "Armenia|Армения", "AR": "Argentina|Аргентина",
		"AT": "Austria|Австрия", "AU": "Australia|Австралия", "AZ": "Azerbaijan|Азербайджан",
		"BE": "Belgium|Бельгия", "BG": "Bulgaria|Болгария", "BR": "Brazil|Бразилия", "BY": "Belarus|Беларусь",
		"CA": "Canada|Канада", "CH": "Switzerland|Швейцария", "CL": "Chile|Чили", "CN": "China|Китай",
		"CY": "Cyprus|Кипр", "CZ": "Czech Republic|Czechia|Чехия", "DE": "Germany|Deutschland|Германия",
		"DK": "Denmark|Дания", "EE": "Estonia|Эстония", "EG": "Egypt|Египет", "ES": "Spain|Испания",
		"FI": "Finland|Финляндия", "FR": "France|Франция", "GB": "United Kingdom|Great Britain|UK|Великобритания",
		"GE": "Georgia|Грузия", "GR": "Greece|Греция", "HK": "Hong Kong|Гонконг", "HR": "Croatia|Хорватия",
		"HU": "Hungary|Венгрия", "ID": "Indonesia|Индонезия", "IE": "Ireland|Ирландия", "IL": "Israel|Израиль",
		"IN": "India|Индия", "IS": "Iceland|Исландия", "IT": "Italy|Италия", "JP": "Japan|Япония",
		"KG": "Kyrgyzstan|Кыргызстан|Киргизия", "KR": "South Korea|Южная Корея", "KZ": "Kazakhstan|Казахстан",
		"LT": "Lithuania|Литва", "LU": "Luxembourg|Люксембург", "LV": "Latvia|Латвия", "MD": "Moldova|Молдова",
		"MX": "Mexico|Мексика", "MY": "Malaysia|Малайзия", "NL": "Netherlands|Holland|Нидерланды|Голландия",
		"NO": "Norway|Норвегия", "NZ": "New Zealand|Новая Зеландия", "PL": "Poland|Польша", "PT": "Portugal|Португалия",
		"RO": "Romania|Румыния", "RS": "Serbia|Сербия", "RU": "Russia|Россия|РФ", "SE": "Sweden|Швеция",
		"SG": "Singapore|Сингапур", "SI": "Slovenia|Словения", "SK": "Slovakia|Словакия", "TH": "Thailand|Таиланд",
		"TR": "Turkey|Türkiye|Турция", "TW": "Taiwan|Тайвань", "UA": "Ukraine|Украина", "US": "United States|США",
		"UZ": "Uzbekistan|Узбекистан", "VN": "Vietnam|Вьетнам", "ZA": "South Africa|ЮАР",
	} {
		for _, name := range strings.Split(names, "|") {
			labels[strings.ToUpper(name)] = code
		}
	}
	return labels
})

func nodeCountry(n *model.Node) string {
	if n == nil {
		return ""
	}
	s := n.Name
	if s == "" {
		s = n.Tag
	}
	labels := countryLabels()
	var code string
	var first rune
	for _, r := range s {
		if r < '🇦' || r > '🇿' {
			first = 0
			continue
		}
		if first == 0 {
			first = r
			continue
		}
		flag := labels[string([]rune{'A' + first - '🇦', 'A' + r - '🇦'})]
		if flag == "" || code != "" && code != flag {
			return ""
		}
		code, first = flag, 0
	}
	words := countryWords(s)
	for i := 0; i < len(words); i++ {
		// Match the longest complete name, e.g. United Arab Emirates.
		for end := min(i+3, len(words)); end > i; end-- {
			name := strings.Join(words[i:end], " ")
			upper := strings.ToUpper(name)
			if len(name) <= 3 && name != upper || upper == "WS" || upper == "SS" || upper == "TLS" {
				continue // Avoid protocol markers and fragments of ordinary words.
			}
			if region := labels[upper]; region != "" {
				if code != "" && code != region {
					return ""
				}
				code, i = region, end-1
				break
			}
		}
	}
	return code
}

func isServerTag(tag string) bool {
	switch strings.ToLower(strings.TrimSpace(tag)) {
	case "", ".", "..", configgen.TagAutoBest, configgen.TagProxySelect, configgen.TagDirect, configgen.TagDirectOVPN, "block", "reject", "global":
		return false
	}
	return true
}

func profileNode(p *model.Profile, tag string) *model.Node {
	if p != nil && isServerTag(tag) {
		for i := range p.Nodes {
			if p.Nodes[i].Tag == tag {
				return &p.Nodes[i]
			}
		}
	}
	return nil
}

// The caller supplies only the active profile. A missing, stale or exhausted
// priority list never expands into the rest of the subscription.
func failoverCandidates(p *model.Profile, active string, policy model.FailoverSettings) []string {
	current := profileNode(p, active)
	if current == nil {
		return nil
	}
	seen := map[string]bool{active: true}
	var tags []string
	switch policy.Mode {
	case "priority":
		available := make(map[string]bool, len(p.Nodes))
		for i := range p.Nodes {
			tag := p.Nodes[i].Tag
			available[tag] = isServerTag(tag)
		}
		for _, tag := range policy.Priority[p.ID] {
			if available[tag] && !seen[tag] {
				seen[tag] = true
				tags = append(tags, tag)
			}
		}
		return tags
	case "", "smart", "same_country":
	default:
		return nil
	}

	type candidate struct {
		tag   string
		local bool
		ping  int
	}
	var ranked []candidate
	country := nodeCountry(current)
	for i := range p.Nodes {
		n := &p.Nodes[i]
		if seen[n.Tag] || !isServerTag(n.Tag) {
			continue
		}
		same := country != "" && nodeCountry(n) == country
		if policy.Mode == "same_country" && !same {
			continue
		}
		seen[n.Tag] = true
		ranked = append(ranked, candidate{n.Tag, same, n.LastPingMs})
	}
	slices.SortStableFunc(ranked, func(a, b candidate) int {
		if a.local != b.local {
			if a.local {
				return -1
			}
			return 1
		}
		if a.ping > 0 && b.ping > 0 {
			return cmp.Compare(a.ping, b.ping)
		}
		return cmp.Compare(b.ping, a.ping) // positive, untested, failed
	})
	for _, n := range ranked {
		tags = append(tags, n.tag)
	}
	return tags
}
