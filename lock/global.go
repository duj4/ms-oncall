package lock

// Defined global lock values.
const (
	// Ensures only a single instance is performing migrations at a time.
	GlobalMigrate = uint32(0x1337) // 4919

	// Currently unused.
	GlobalEngineProcessing = uint32(0x1234) // 4660

	// Ensures only a single instance is sending messages,
	// this includes out-of-transaction processes.
	GlobalMessageSending = uint32(0x1330) // 4912

	// Currently unused.
	RegionalEngineProcessing = uint32(0x1342) // 4930

	// Currently unused.
	ModularEngineProcessing = uint32(0x1347) // 4935
)
