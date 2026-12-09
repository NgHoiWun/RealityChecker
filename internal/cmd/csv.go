package cmd

import (
	"encoding/csv"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"RealityChecker/internal/ui"
)

// executeCSV 从CSV文件批量检测域名
func (r *RootCmd) executeCSV(csvFile string) {
	// 检查文件是否存在
	if _, err := os.Stat(csvFile); os.IsNotExist(err) {
		ui.PrintErrorWithDetails(
			fmt.Sprintf("错误：CSV文件不存在 '%s'", csvFile),
			"请使用 RealiTLScanner 工具扫描，得到 CSV 文件",
			"命令：./RealiTLScanner -addr <VPS IP> -port 443 -thread 100 -timeout 5 -out file.csv",
			"（提示：RealiTLScanner 尽量在本地运行，不要在远端）",
			"（重要：多次运行时请更改输出文件名，如 file1.csv、file2.csv 等）",
		)
		return
	}

	// 读取CSV文件
	file, err := os.Open(csvFile)
	if err != nil {
		ui.PrintError(fmt.Sprintf("错误：无法打开CSV文件 '%s': %v", csvFile, err))
		return
	}
	defer file.Close()

	// 解析CSV
	reader := csv.NewReader(file)
	reader.FieldsPerRecord = -1 // 兼容不同扫描行字段数不一致的情况
	records, err := reader.ReadAll()
	if err != nil {
		ui.PrintErrorWithDetails(
			fmt.Sprintf("错误：解析CSV文件失败: %v", err),
			"请使用 RealiTLScanner 工具扫描，得到 CSV 文件",
			"命令：./RealiTLScanner -addr <VPS IP> -port 443 -thread 100 -timeout 5 -out file.csv",
			"（提示：RealiTLScanner 尽量在本地运行，不要在远端）",
			"（重要：多次运行时请更改输出文件名，如 file1.csv、file2.csv 等）",
		)
		return
	}

	if len(records) == 0 {
		ui.PrintErrorWithDetails(
			"错误：CSV文件格式错误或为空",
			"请使用 RealiTLScanner 工具扫描，得到 CSV 文件",
			"命令：./RealiTLScanner -addr <VPS IP> -port 443 -thread 100 -timeout 5 -out file.csv",
			"（提示：RealiTLScanner 尽量在本地运行，不要在远端）",
			"（重要：多次运行时请更改输出文件名，如 file1.csv、file2.csv 等）",
		)
		return
	}

	// 提取域名（动态识别 CERT_DOMAIN 列，兼容 v0.2.3 新版、旧版及单列域名 CSV）
	domains := extractDomainsFromCSV(records)
	if len(domains) == 0 {
		ui.PrintErrorWithDetails(
			"错误：未找到有效的域名",
			"请使用 RealiTLScanner 工具扫描，得到 CSV 文件",
			"命令：./RealiTLScanner -addr <VPS IP> -port 443 -thread 100 -timeout 5 -out file.csv",
			"（提示：RealiTLScanner 尽量在本地运行，不要在远端）",
			"（重要：多次运行时请更改输出文件名，如 file1.csv、file2.csv 等）",
		)
		return
	}

	fmt.Printf("[%s] 从CSV文件提取到 %d 个域名\n", time.Now().Format("15:04:05"), len(domains))
	ui.PrintTimestampedMessage("开始批量检测...")

	_, err = r.batchManager.CheckDomains(r.ctx, domains)
	if err != nil {
		fmt.Printf("批量检测失败: %v\n", err)
		return
	}

	// 显示广告
	ui.PrintAdvertisement()
}

// findDomainColIndex 根据首行表头动态定位域名所在列；若首行不是表头则返回 (-1, false)
func findDomainColIndex(firstRow []string) (int, bool) {
	isHeader := false
	domainCol := -1

	for idx, rawCol := range firstRow {
		col := strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(rawCol, "\ufeff")))
		switch col {
		case "IP", "ORIGIN", "TLS", "ALPN", "CURVE", "CERT_LENGTH", "CERT_SIGNATURE", "CERT_PUBLICKEY", "CERT_DOMAIN", "CERT_ISSUER", "GEO_CODE", "DOMAIN", "HOST":
			isHeader = true
		}
		if col == "CERT_DOMAIN" || col == "DOMAIN" || col == "HOST" {
			domainCol = idx
		}
	}

	if !isHeader {
		return 0, false
	}
	if domainCol >= 0 {
		return domainCol, true
	}
	// 有表头但未找到明确列名时，回退到第 3 列（兼容早期版本）
	return 2, true
}

// extractDomainsFromCSV 从CSV记录中提取域名
func extractDomainsFromCSV(records [][]string) []string {
	var domains []string
	domainSet := make(map[string]bool) // 用于去重

	domainCol, hasHeader := findDomainColIndex(records[0])
	startRow := 0
	if hasHeader {
		startRow = 1
	}

	for i := startRow; i < len(records); i++ {
		if domainCol < 0 || domainCol >= len(records[i]) {
			continue
		}

		certDomain := strings.TrimSpace(records[i][domainCol])
		if certDomain == "" {
			continue
		}

		// 清理域名（移除引号等）
		certDomain = strings.Trim(certDomain, "\"'")
		certDomain = strings.TrimSpace(certDomain)

		// 排除一些不需要的域名
		if shouldExcludeDomain(certDomain) {
			continue
		}

		// 去重
		if !domainSet[certDomain] {
			domains = append(domains, certDomain)
			domainSet[certDomain] = true
		}
	}

	return domains
}

// shouldExcludeDomain 判断是否应该排除某个域名
func shouldExcludeDomain(domain string) bool {
	// 1. 排除包含通配符(*)或空格/斜杠的非标准主机名
	if strings.Contains(domain, "*") || strings.Contains(domain, " ") || strings.Contains(domain, "/") {
		return true
	}

	// 2. 排除列表
	excludePatterns := []string{
		"localhost",
		"server.domain.com",
		"johnnasmalley.hostname",
		"Kubernetes Ingress Controller Fake Certificate",
		"CloudFlare Origin Certificate",
		"FortiGate",
		"Unspecified",
	}

	domainLower := strings.ToLower(domain)

	for _, pattern := range excludePatterns {
		if strings.Contains(domainLower, strings.ToLower(pattern)) {
			return true
		}
	}

	// 3. 排除合法 IPv4 / IPv6 地址
	if net.ParseIP(domain) != nil {
		return true
	}

	// 4. 排除无效域名（太短、无点号或首尾带点）
	if len(domain) < 3 || !strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return true
	}

	// 5. 排除包含多个连续点的域名
	if strings.Contains(domain, "..") {
		return true
	}

	return false
}
