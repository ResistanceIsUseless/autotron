module github.com/resistanceisuseless/autotron

go 1.25.0

require (
	github.com/ResistanceIsUseless/zoidberg v0.0.0
	github.com/google/uuid v1.6.0
	github.com/neo4j/neo4j-go-driver/v5 v5.28.4
	github.com/spf13/cobra v1.10.2
	gopkg.in/yaml.v3 v3.0.1
)

replace github.com/ResistanceIsUseless/zoidberg => ../zoidberg

require (
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/spf13/pflag v1.0.9 // indirect
	golang.org/x/sync v0.20.0 // indirect
)
