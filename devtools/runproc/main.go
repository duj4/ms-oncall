package main

import (
	"bytes"
	"flag"
	"log"
	"os"
	"os/signal"

	"github.com/target/goalert/migrate/migratecli"
)

func parseFiles(args []string) (string, string, error) {
	fs := flag.NewFlagSet("runproc", flag.ContinueOnError)
	file := fs.String("f", "", "Procfile to run.")
	localFile := fs.String("l", "", "Local Procfile to append.")
	if err := migratecli.ParseToolFlags(fs, args); err != nil {
		return "", "", err
	}
	if fs.NArg() != 0 || *file == "" {
		return "", "", migratecli.ErrInvalidInput
	}
	// A task file can start the service under any filename.
	launch := migratecli.Automatic{Procfiles: []string{*file, *localFile}}
	if err := launch.Check(); err != nil {
		return "", "", err
	}
	return *file, *localFile, nil
}

func main() {
	log.SetFlags(log.Lshortfile)
	file, localFile, err := parseFiles(os.Args[1:])
	if err == flag.ErrHelp {
		return
	}
	if err != nil {
		log.Fatal(err)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		log.Fatal(err)
	}

	var envData []byte
	if localFile != "" {
		envData, _ = os.ReadFile(localFile)
	}

	buf := bytes.NewBuffer(data)
	buf.WriteString("\n")
	buf.Write(envData)

	tasks, err := Parse(buf)
	if err != nil {
		log.Fatalln(err)
	}
	log.SetFlags(log.Lshortfile)

	run := NewRunner(tasks)

	ch := make(chan os.Signal, 3)
	signal.Notify(ch, shutdownSignals...)
	go func() {
		<-ch
		go run.Stop()
		<-ch
		os.Exit(1)
	}()

	err = run.Run()
	if err != nil {
		log.Fatalln(err)
	}
}
