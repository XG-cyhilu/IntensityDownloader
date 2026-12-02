// SPDX-License-Identifier: AGPL-3.0-only
// 测试专用：把本地文件包成单文件 torrent，并挂一个 HTTP webseed。
package main

import (
	"flag"
	"log"
	"os"

	"github.com/anacrolix/torrent/bencode"
	"github.com/anacrolix/torrent/metainfo"
)

func main() {
	filePath := flag.String("file", "", "要打包的文件")
	name := flag.String("name", "", "种子内文件名（默认取文件名）")
	webseed := flag.String("webseed", "", "HTTP webseed 地址")
	out := flag.String("out", "test.torrent", "输出 torrent 路径")
	flag.Parse()

	if *filePath == "" {
		log.Fatal("需要 -file")
	}

	info := metainfo.Info{PieceLength: 256 * 1024}
	if err := info.BuildFromFilePath(*filePath); err != nil {
		log.Fatalf("扫描文件失败: %v", err)
	}
	if *name != "" {
		info.Name = *name
	}
	infoBytes, err := bencode.Marshal(info)
	if err != nil {
		log.Fatalf("编码 info 失败: %v", err)
	}

	mi := metainfo.MetaInfo{InfoBytes: infoBytes}
	if *webseed != "" {
		mi.UrlList = []string{*webseed}
	}
	mi.Announce = "" // 本地测试不依赖 tracker

	f, err := os.Create(*out)
	if err != nil {
		log.Fatalf("创建输出失败: %v", err)
	}
	defer f.Close()
	if err := mi.Write(f); err != nil {
		log.Fatalf("写入种子失败: %v", err)
	}
	log.Printf("ok name=%s", info.Name)
}
