package ui

import (
	"fmt"
	"time"

	"RealityChecker/internal/version"
)

// PrintUsage 打印使用说明
func PrintUsage() {
	fmt.Printf("Reality协议目标网站检测器 %s\n\n", version.GetVersion())
	fmt.Println("用法:")
	fmt.Println("  reality-checker check <domain>          检测单个域名")
	fmt.Println("  reality-checker batch <domain1> <domain2> <domain3> ...  批量检测域名")
	fmt.Println("  reality-checker csv <csv_file>          从CSV文件批量检测域名")
	fmt.Println("")
	fmt.Println("示例:")
	fmt.Println("  reality-checker check apple.com")
	fmt.Println("  reality-checker batch apple.com tesla.com microsoft.com")
	fmt.Println("  reality-checker csv file.csv")
}

// PrintTimestampedMessage 打印带时间戳的消息
func PrintTimestampedMessage(format string, args ...interface{}) {
	timestamp := time.Now().Format("15:04:05")
	message := fmt.Sprintf(format, args...)
	fmt.Printf("[%s] %s\n", timestamp, message)
}

// PrintError 打印错误信息（带空行间距）
func PrintError(message string) {
	fmt.Println()
	fmt.Println(message)
	fmt.Println()
}

// PrintErrorWithDetails 打印错误信息和详细信息
func PrintErrorWithDetails(message string, details ...string) {
	fmt.Println()
	fmt.Println(message)
	for _, detail := range details {
		fmt.Println(detail)
	}
	fmt.Println()
}

// getVersionInfo 获取当前版本信息字符串
func getVersionInfo() string {
	return version.GetVersion()
}

// getDisplayWidth 计算字符串的显示宽度（中文字符占2个位置）
func getDisplayWidth(s string) int {
	width := 0
	for _, r := range s {
		if r < 128 {
			// ASCII字符占1个位置
			width++
		} else {
			// 中文字符占2个位置
			width += 2
		}
	}
	return width
}

// PrintAdvertisement 打印项目归属信息
func PrintAdvertisement() {
	// 使用颜色代码
	blue := "\033[36m"  // 青色
	white := "\033[37m" // 白色
	reset := "\033[0m"  // 重置颜色

	fmt.Println()
	fmt.Printf("%s-----------------------------------------------------%s\n", white, reset)
	fmt.Println()
	fmt.Printf("%s  原作者项目：%shttps://github.com/V2RaySSR/RealityChecker%s\n",
		white,
		blue,
		reset)
	fmt.Println()
}
