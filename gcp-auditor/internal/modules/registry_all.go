package modules

import (
	"gcp-auditor/internal/core"
	"gcp-auditor/internal/modules/disks"
	"gcp-auditor/internal/modules/iam"
	"gcp-auditor/internal/modules/network"
	"gcp-auditor/internal/modules/owners"
	"gcp-auditor/internal/modules/sakeys"
	"gcp-auditor/internal/modules/sql"
	"gcp-auditor/internal/modules/storage"
	"gcp-auditor/internal/modules/toxic"
)

func RegisterAll(reg *core.Registry) {
	reg.Register(network.New())
	reg.Register(toxic.New())

	reg.Register(storage.New())
	reg.Register(sql.New())

	reg.Register(disks.New())

	reg.Register(iam.New())
	reg.Register(owners.New())
	reg.Register(sakeys.New())
}
