package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/GreyRaphael/agy-auth/internal/auth"
	"github.com/GreyRaphael/agy-auth/internal/config"
	"github.com/GreyRaphael/agy-auth/internal/hub"
	"github.com/GreyRaphael/agy-auth/internal/server"
)

var version = "0.1.0"

func main() {
	log.SetFlags(log.Ltime)

	var (
		flagListen           string
		flagHubPort          int
		flagAgyBin           string
		flagDataDir          string
		flagRequireAuthLocal bool
		flagInitConfig       bool
		flagResetPassword    bool
		flagVersion          bool
	)

	flag.StringVar(&flagListen, "listen", "", "监听地址，默认读取 config.json 或 127.0.0.1:4400")
	flag.IntVar(&flagHubPort, "hub-port", 0, "内部 agy --hub 端口，0 表示自动分配空闲端口")
	flag.StringVar(&flagAgyBin, "agy-bin", "", "agy 可执行文件路径，默认 agy")
	flag.StringVar(&flagDataDir, "data-dir", "", "配置文件与 state.json 所在目录，默认使用可执行文件所在目录（portable）")
	flag.BoolVar(&flagRequireAuthLocal, "require-auth-local", false, "是否对纯本机 localhost 访问也强制密码登录")
	flag.BoolVar(&flagInitConfig, "init-config", false, "在配置目录生成默认 config.json 后退出")
	flag.BoolVar(&flagResetPassword, "reset-password", false, "将登录密码重置为默认密码 Admin1984 并吊销所有会话后退出")
	flag.BoolVar(&flagVersion, "version", false, "显示版本信息")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "用法: %s [选项] [-- 透传给 agy --hub 的额外参数]\n\n选项:\n", filepath.Base(os.Args[0]))
		flag.PrintDefaults()
	}
	flag.Parse()

	if flagVersion {
		fmt.Printf("agy-auth %s\n", version)
		return
	}

	dataDir := flagDataDir
	if dataDir == "" {
		exeDir, err := config.ExecutableDir()
		if err != nil {
			log.Fatalf("无法定位可执行文件目录: %v", err)
		}
		dataDir = exeDir
	}

	if flagInitConfig {
		cfgPath := filepath.Join(dataDir, config.ConfigFileName)
		if err := config.WriteDefault(cfgPath); err != nil {
			log.Fatalf("生成默认配置失败: %v", err)
		}
		fmt.Printf("已生成默认配置文件: %s\n", cfgPath)
		return
	}

	cfg, cfgPath, err := config.Load(dataDir)
	if err != nil {
		log.Fatalf("加载配置失败: %v", err)
	}

	overrides := config.Overrides{
		ExtraAgyArgs: flag.Args(),
	}
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "listen":
			overrides.Listen = &flagListen
		case "hub-port":
			overrides.HubPort = &flagHubPort
		case "agy-bin":
			overrides.AgyBin = &flagAgyBin
		case "require-auth-local":
			overrides.RequireAuthLocal = &flagRequireAuthLocal
		}
	})
	cfg, err = cfg.ApplyOverrides(overrides)
	if err != nil {
		log.Fatalf("参数无效: %v", err)
	}

	statePath := filepath.Join(dataDir, config.StateFileName)
	store, created, err := auth.Open(statePath)
	if err != nil {
		log.Fatalf("初始化认证状态失败: %v", err)
	}

	if flagResetPassword {
		if err := store.ResetToDefault(); err != nil {
			log.Fatalf("重置密码失败: %v", err)
		}
		fmt.Printf("已将密码重置为默认密码 %s（首次远程登录需强制修改），旧会话已全部吊销。\n状态文件: %s\n",
			auth.DefaultPassword, statePath)
		return
	}

	// Bind listen port before launching child agy --hub to fail fast on port conflicts.
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		log.Fatalf("监听 %s 失败: %v", cfg.Listen, err)
	}

	runner := hub.NewRunner(hub.Options{
		Binary:    cfg.AgyBin,
		HubPort:   cfg.HubPort,
		ExtraArgs: cfg.AgyArgs,
		Output:    os.Stdout,
	})
	if err := runner.Start(); err != nil {
		_ = ln.Close()
		log.Fatalf("启动 agy --hub 失败: %v", err)
	}

	limiter := auth.NewRateLimiter(
		cfg.RateLimitMaxFailures,
		time.Duration(cfg.RateLimitWindowSeconds)*time.Second,
	)
	handler := server.New(cfg, store, limiter, runner)
	httpServer := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	_, listenPort, _ := net.SplitHostPort(ln.Addr().String())
	printBanner(cfg, cfgPath, statePath, listenPort, runner.State().Port, created, store.MustChangePassword())

	srvErrCh := make(chan error, 1)
	go func() {
		if err := httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			srvErrCh <- err
		}
		close(srvErrCh)
	}()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	exitCode := 0
	select {
	case sig := <-sigCh:
		log.Printf("收到信号 %v，正在优雅停止 agy-auth 与 agy --hub...", sig)
	case <-runner.Done():
		log.Printf("子进程 agy --hub 已退出: %v", runner.Err())
		exitCode = 1
	case err := <-srvErrCh:
		if err != nil {
			log.Printf("HTTP 服务异常退出: %v", err)
			exitCode = 1
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
	if err := runner.Stop(5 * time.Second); err != nil {
		log.Printf("停止 agy --hub 时出现警告: %v", err)
	}

	if exitCode != 0 {
		os.Exit(exitCode)
	}
}

func printBanner(cfg config.Config, cfgPath, statePath, listenPort string, hubPort int, created, mustChange bool) {
	fmt.Printf("============================================================\n")
	fmt.Printf("agy-auth %s 已启动\n", version)
	fmt.Printf("对外监听:   http://%s\n", cfg.Listen)
	if !cfg.RequireAuthLocal {
		fmt.Printf("本机直连:   http://localhost:%s/ (纯本机免密)\n", listenPort)
	}
	fmt.Printf("密码管理:   /_agy_auth/password\n")
	fmt.Printf("内部 Hub:   http://127.0.0.1:%d (由 agy-auth 托管)\n", hubPort)
	fmt.Printf("便携目录:   %s\n", filepath.Dir(statePath))
	if _, err := os.Stat(cfgPath); err == nil {
		fmt.Printf("配置文件:   %s\n", cfgPath)
	}
	fmt.Printf("状态文件:   %s\n", statePath)
	if created || mustChange {
		fmt.Printf("[安全提示]  当前使用默认密码 %s，远程首次登录后必须修改密码才能进入 Hub。\n", auth.DefaultPassword)
	}
	fmt.Printf("============================================================\n")
}
