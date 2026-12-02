// SPDX-License-Identifier: AGPL-3.0-only
//
// bt-agent：Volt 的 BT 引擎子进程。基于 anacrolix/torrent（MPL-2.0），
// 只做一件事：吃 magnet 或 .torrent，落到指定目录，按秒向 stdout 吐 JSON 进度。
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/anacrolix/torrent"
	"github.com/anacrolix/torrent/metainfo"
	"github.com/anacrolix/torrent/storage"
)

type progress struct {
	State   string `json:"state"`
	Name    string `json:"name,omitempty"`
	Done    int64  `json:"done"`
	Total   int64  `json:"total"`
	Speed   int64  `json:"speed"`
	Peers   int    `json:"peers"`
	Message string `json:"message,omitempty"`
}

func emit(p progress) {
	b, err := json.Marshal(p)
	if err != nil {
		return
	}
	fmt.Printf("%s\n", b)
}

func main() {
	out := flag.String("out", ".", "保存目录")
	state := flag.String("state", "", "会话状态目录（piece completion 数据库），留空则用系统临时目录")
	port := flag.Int("port", 0, "监听端口，0 为随机")
	metaTimeout := flag.Duration("meta-timeout", 120*time.Second, "等待磁力元数据的上限")
	noDht := flag.Bool("no-dht", false, "关闭 DHT")
	noTrackers := flag.Bool("no-trackers", false, "关闭 tracker")
	flag.Parse()

	if flag.NArg() < 1 {
		emit(progress{State: "error", Message: "缺少 magnet 或 .torrent 参数"})
		os.Exit(2)
	}
	src := flag.Arg(0)

	if err := os.MkdirAll(*out, 0o755); err != nil {
		emit(progress{State: "error", Message: "无法创建保存目录: " + err.Error()})
		os.Exit(2)
	}
	abs, err := filepath.Abs(*out)
	if err != nil {
		abs = *out
	}

	// piece completion 库单独放 state 目录，别把 .torrent.bolt.db 丢进下载目录
	stateDir := *state
	if stateDir == "" {
		stateDir = filepath.Join(os.TempDir(), "intsdl-bt-state")
	}
	stateDir, err = filepath.Abs(stateDir)
	if err != nil {
		stateDir = *state
	}
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		emit(progress{State: "error", Message: "无法创建状态目录: " + err.Error()})
		os.Exit(2)
	}

	cfg := torrent.NewDefaultClientConfig()
	cfg.DataDir = abs
	cfg.Seed = false
	cfg.NoUpload = true
	cfg.NoDHT = *noDht
	if *noTrackers {
		cfg.DisableTrackers = true
	}
	if *port > 0 {
		cfg.ListenPort = *port
	}

	pc, pcErr := storage.NewBoltPieceCompletion(stateDir)
	if pcErr != nil {
		pc = storage.NewMapPieceCompletion()
	}
	cfg.DefaultStorage = storage.NewFileOpts(storage.NewFileClientOpts{
		ClientBaseDir:   abs,
		PieceCompletion: pc,
	})

	client, err := torrent.NewClient(cfg)
	if err != nil {
		emit(progress{State: "error", Message: "创建 BT 客户端失败: " + err.Error()})
		os.Exit(1)
	}
	defer client.Close()

	var t *torrent.Torrent
	if strings.HasPrefix(strings.ToLower(src), "magnet:") {
		t, err = client.AddMagnet(src)
		if err != nil {
			emit(progress{State: "error", Message: "解析磁力链接失败: " + err.Error()})
			os.Exit(1)
		}
	} else {
		mi, loadErr := metainfo.LoadFromFile(src)
		if loadErr != nil {
			emit(progress{State: "error", Message: "读取 torrent 失败: " + loadErr.Error()})
			os.Exit(1)
		}
		t, err = client.AddTorrent(mi)
		if err != nil {
			emit(progress{State: "error", Message: "加载种子失败: " + err.Error()})
			os.Exit(1)
		}
		if len(mi.UrlList) > 0 {
			t.AddWebSeeds(mi.UrlList)
		}
	}
	defer t.Drop()

	// 没有这一步就只会挂着等别人来要，永远不主动下
	t.DownloadAll()

	// 磁力链要先拿元数据，超时就认输
	if t.Info() == nil {
		select {
		case <-t.GotInfo():
		case <-time.After(*metaTimeout):
			emit(progress{State: "error", Message: "等待磁力元数据超时"})
			os.Exit(1)
		}
	}

	name := t.Name()
	total := t.Length()
	emit(progress{State: "metadata", Name: name, Total: total})

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	var lastDone int64
	var lastAt = time.Now()

	for {
		select {
		case <-sig:
			emit(progress{State: "error", Message: "收到终止信号", Name: name, Done: t.BytesCompleted(), Total: total})
			client.Close()
			os.Exit(1)

		case <-ticker.C:
			done := t.BytesCompleted()
			now := time.Now()
			seconds := now.Sub(lastAt).Seconds()
			speed := int64(0)
			if seconds > 0.05 {
				speed = int64(float64(done-lastDone) / seconds)
			}
			lastDone, lastAt = done, now

			p := progress{
				State: "running",
				Name:  name,
				Done:  done,
				Total: total,
				Speed: speed,
				Peers: t.Stats().ActivePeers,
			}
			if total > 0 && done >= total {
				p.State = "done"
				p.Speed = 0
				emit(p)
				// 给校验留一点时间再退
				time.Sleep(500 * time.Millisecond)
				client.Close()
				os.Exit(0)
			}
			emit(p)
		}
	}
}
