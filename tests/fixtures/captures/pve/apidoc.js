// SPDX-License-Identifier: MIT
// Clean-room non-AGPL Proxmox VE nested API schema tree fixture (REQ-070, REQ-121)
const apiSchema = [
  {
    "path": "/version",
    "info": {
      "GET": { "name": "version", "description": "Read PVE API version and release metadata" }
    }
  },
  {
    "path": "/access",
    "info": { "GET": { "name": "index", "description": "Access control index" } },
    "children": [
      { "path": "/access/users", "info": { "GET": { "name": "index", "description": "List PVE users" } } },
      { "path": "/access/users/{userid}/token", "info": { "GET": { "name": "index", "description": "List user API tokens" } } },
      { "path": "/access/tfa", "info": { "GET": { "name": "list_tfa", "description": "List TFA entries" } } },
      { "path": "/access/acl", "info": { "GET": { "name": "read_acl", "description": "Read ACL rules" } } },
      { "path": "/access/roles", "info": { "GET": { "name": "index", "description": "List RBAC roles" } } },
      { "path": "/access/groups", "info": { "GET": { "name": "index", "description": "List groups" } } },
      { "path": "/access/domains", "info": { "GET": { "name": "index", "description": "List authentication realms" } } }
    ]
  },
  {
    "path": "/cluster",
    "info": { "GET": { "name": "index", "description": "Cluster directory index" } },
    "children": [
      { "path": "/cluster/status", "info": { "GET": { "name": "get_status", "description": "Get cluster quorum and node status" } } },
      { "path": "/cluster/resources", "info": { "GET": { "name": "resources", "description": "List cluster resources" } } },
      { "path": "/cluster/tasks", "info": { "GET": { "name": "tasks", "description": "List recent cluster tasks" } } },
      { "path": "/cluster/options", "info": { "GET": { "name": "get_options", "description": "Read datacenter options" }, "PUT": { "name": "set_options", "description": "Update datacenter options" } } },
      { "path": "/cluster/nextid", "info": { "GET": { "name": "nextid", "description": "Get next free VMID" } } },
      { "path": "/cluster/log", "info": { "GET": { "name": "log", "description": "Read cluster log" } } },
      { "path": "/cluster/config/nodes", "info": { "GET": { "name": "nodes", "description": "List corosync cluster nodes" } } },
      { "path": "/cluster/config/totem", "info": { "GET": { "name": "totem", "description": "Read corosync totem configuration" } } },
      { "path": "/cluster/backup", "info": { "GET": { "name": "index", "description": "List vzdump backup schedules" } } },
      { "path": "/cluster/backup-info/not-backed-up", "info": { "GET": { "name": "get_guests_not_in_backup", "description": "List guests excluded from backups" } } },
      { "path": "/cluster/replication", "info": { "GET": { "name": "index", "description": "List replication jobs" } } },
      {
        "path": "/cluster/firewall",
        "info": { "GET": { "name": "index", "description": "Cluster firewall index" } },
        "children": [
          { "path": "/cluster/firewall/options", "info": { "GET": { "name": "get_options", "description": "Read cluster firewall options" }, "PUT": { "name": "set_options", "description": "Set cluster firewall options" } } },
          { "path": "/cluster/firewall/rules", "info": { "GET": { "name": "get_rules", "description": "List cluster firewall rules" }, "POST": { "name": "create_rule", "description": "Create cluster firewall rule" } } },
          { "path": "/cluster/firewall/rules/{pos}", "info": { "GET": { "name": "get_rule", "description": "Read single cluster firewall rule" }, "PUT": { "name": "update_rule", "description": "Update cluster firewall rule" }, "DELETE": { "name": "delete_rule", "description": "Delete cluster firewall rule" } } },
          { "path": "/cluster/firewall/aliases", "info": { "GET": { "name": "get_aliases", "description": "List firewall aliases" } } },
          { "path": "/cluster/firewall/ipset", "info": { "GET": { "name": "ipset_index", "description": "List firewall IP sets" } } },
          { "path": "/cluster/firewall/groups", "info": { "GET": { "name": "list_security_groups", "description": "List firewall security groups" } } }
        ]
      },
      {
        "path": "/cluster/ha",
        "info": { "GET": { "name": "index", "description": "Cluster HA index" } },
        "children": [
          { "path": "/cluster/ha/status/current", "info": { "GET": { "name": "status", "description": "Read current HA manager status" } } },
          { "path": "/cluster/ha/resources", "info": { "GET": { "name": "index", "description": "List HA resources" } } },
          { "path": "/cluster/ha/groups", "info": { "GET": { "name": "index", "description": "List HA groups" } } }
        ]
      },
      { "path": "/cluster/notifications/targets", "info": { "GET": { "name": "get_all_targets", "description": "List notification targets" } } },
      { "path": "/cluster/notifications/matchers", "info": { "GET": { "name": "get_matchers", "description": "List notification matchers" } } },
      { "path": "/cluster/sdn/vnets", "info": { "GET": { "name": "index", "description": "List SDN vnets" } } },
      { "path": "/cluster/sdn/zones", "info": { "GET": { "name": "index", "description": "List SDN zones" } } }
    ]
  },
  {
    "path": "/storage",
    "info": { "GET": { "name": "index", "description": "List datacenter storage definitions" } }
  },
  {
    "path": "/pools",
    "info": { "GET": { "name": "index", "description": "List resource pools" } }
  },
  {
    "path": "/nodes",
    "info": { "GET": { "name": "index", "description": "List cluster nodes" } },
    "children": [
      { "path": "/nodes/{node}/status", "info": { "GET": { "name": "status", "description": "Read node CPU/RAM/kernel status" } } },
      { "path": "/nodes/{node}/version", "info": { "GET": { "name": "version", "description": "Read node PVE version" } } },
      { "path": "/nodes/{node}/subscription", "info": { "GET": { "name": "get", "description": "Read node subscription status" } } },
      { "path": "/nodes/{node}/certificates/info", "info": { "GET": { "name": "info", "description": "List node TLS certificates" } } },
      { "path": "/nodes/{node}/apt/update", "info": { "GET": { "name": "list_updates", "description": "List pending APT package updates" } } },
      { "path": "/nodes/{node}/apt/versions", "info": { "GET": { "name": "versions", "description": "Get installed Proxmox package versions" } } },
      { "path": "/nodes/{node}/network", "info": { "GET": { "name": "index", "description": "List node network interfaces" } } },
      { "path": "/nodes/{node}/firewall/options", "info": { "GET": { "name": "get_options", "description": "Read node firewall options" }, "PUT": { "name": "set_options", "description": "Set node firewall options" } } },
      { "path": "/nodes/{node}/firewall/rules", "info": { "GET": { "name": "get_rules", "description": "List node firewall rules" }, "POST": { "name": "create_rule", "description": "Create node firewall rule" } } },
      { "path": "/nodes/{node}/firewall/rules/{pos}", "info": { "GET": { "name": "get_rule", "description": "Read node firewall rule" }, "PUT": { "name": "update_rule", "description": "Update node firewall rule" }, "DELETE": { "name": "delete_rule", "description": "Delete node firewall rule" } } },
      { "path": "/nodes/{node}/ceph/status", "info": { "GET": { "name": "status", "description": "Read Ceph cluster status from node" } } },
      { "path": "/nodes/{node}/ceph/osd", "info": { "GET": { "name": "index", "description": "List Ceph OSDs" } } },
      { "path": "/nodes/{node}/disks/zfs", "info": { "GET": { "name": "index", "description": "List ZFS pools" } } },
      { "path": "/nodes/{node}/disks/list", "info": { "GET": { "name": "list", "description": "List physical block disks" } } },
      { "path": "/nodes/{node}/storage", "info": { "GET": { "name": "index", "description": "List node storage pools" } } },
      { "path": "/nodes/{node}/storage/{storage}/content", "info": { "GET": { "name": "index", "description": "List storage volumes and templates" } } },
      { "path": "/nodes/{node}/aplinfo", "info": { "GET": { "name": "aplinfo", "description": "List available LXC appliance templates" }, "POST": { "name": "download", "description": "Download LXC appliance template" } } },
      { "path": "/nodes/{node}/vzdump", "info": { "POST": { "name": "vzdump", "description": "Trigger guest backup job" } } },
      { "path": "/nodes/{node}/tasks", "info": { "GET": { "name": "node_tasks", "description": "List node tasks" } } },
      { "path": "/nodes/{node}/tasks/{upid}/status", "info": { "GET": { "name": "read_task_status", "description": "Read UPID task status" } } },
      { "path": "/nodes/{node}/tasks/{upid}/log", "info": { "GET": { "name": "read_task_log", "description": "Read UPID task log" } } },
      {
        "path": "/nodes/{node}/qemu",
        "info": { "GET": { "name": "vmlist", "description": "List QEMU VMs on node" } },
        "children": [
          { "path": "/nodes/{node}/qemu/{vmid}/status/current", "info": { "GET": { "name": "vm_status", "description": "Read QEMU VM runtime status" } } },
          { "path": "/nodes/{node}/qemu/{vmid}/status/start", "info": { "POST": { "name": "vm_start", "description": "Start QEMU VM" } } },
          { "path": "/nodes/{node}/qemu/{vmid}/config", "info": { "GET": { "name": "vm_config", "description": "Read QEMU VM configuration" }, "PUT": { "name": "update_vm", "description": "Update QEMU VM configuration" }, "POST": { "name": "update_vm_async", "description": "Update QEMU VM configuration asynchronously" } } },
          { "path": "/nodes/{node}/qemu/{vmid}/pending", "info": { "GET": { "name": "vm_pending", "description": "Read QEMU VM pending configuration changes" } } },
          { "path": "/nodes/{node}/qemu/{vmid}/clone", "info": { "POST": { "name": "clone_vm", "description": "Clone QEMU VM or template" } } },
          { "path": "/nodes/{node}/qemu/{vmid}/resize", "info": { "PUT": { "name": "resize_vm", "description": "Grow QEMU VM disk" } } },
          { "path": "/nodes/{node}/qemu/{vmid}/migrate", "info": { "POST": { "name": "migrate_vm", "description": "Live migrate QEMU VM" } } },
          { "path": "/nodes/{node}/qemu/{vmid}/snapshot", "info": { "GET": { "name": "snapshot_list", "description": "List QEMU VM snapshots" }, "POST": { "name": "snapshot", "description": "Create QEMU VM snapshot" } } },
          { "path": "/nodes/{node}/qemu/{vmid}/snapshot/{snapname}", "info": { "DELETE": { "name": "delsnapshot", "description": "Delete QEMU VM snapshot" } } },
          { "path": "/nodes/{node}/qemu/{vmid}/snapshot/{snapname}/rollback", "info": { "POST": { "name": "rollback", "description": "Rollback QEMU VM snapshot" } } },
          { "path": "/nodes/{node}/qemu/{vmid}/firewall/options", "info": { "GET": { "name": "get_options", "description": "Read QEMU VM firewall options" }, "PUT": { "name": "set_options", "description": "Update QEMU VM firewall options" } } },
          { "path": "/nodes/{node}/qemu/{vmid}/firewall/rules", "info": { "GET": { "name": "get_rules", "description": "List QEMU VM firewall rules" }, "POST": { "name": "create_rule", "description": "Create QEMU VM firewall rule" } } },
          { "path": "/nodes/{node}/qemu/{vmid}/firewall/rules/{pos}", "info": { "GET": { "name": "get_rule", "description": "Read QEMU VM firewall rule" }, "PUT": { "name": "update_rule", "description": "Update QEMU VM firewall rule" }, "DELETE": { "name": "delete_rule", "description": "Delete QEMU VM firewall rule" } } },
          { "path": "/nodes/{node}/qemu/{vmid}/firewall/aliases", "info": { "GET": { "name": "get_aliases", "description": "List QEMU VM firewall IP aliases" } } },
          { "path": "/nodes/{node}/qemu/{vmid}/firewall/ipset", "info": { "GET": { "name": "ipset_index", "description": "List QEMU VM firewall IPSets" } } },
          { "path": "/nodes/{node}/qemu/{vmid}/firewall/ipset/{name}", "info": { "GET": { "name": "get_ipset", "description": "List QEMU VM firewall IPSet CIDR entries" } } }
        ]
      },
      {
        "path": "/nodes/{node}/lxc",
        "info": { "GET": { "name": "vmlist", "description": "List LXC containers on node" }, "POST": { "name": "create_vm", "description": "Create LXC container" } },
        "children": [
          { "path": "/nodes/{node}/lxc/{vmid}/status/current", "info": { "GET": { "name": "vm_status", "description": "Read LXC runtime status" } } },
          { "path": "/nodes/{node}/lxc/{vmid}/status/start", "info": { "POST": { "name": "vm_start", "description": "Start LXC container" } } },
          { "path": "/nodes/{node}/lxc/{vmid}/config", "info": { "GET": { "name": "vm_config", "description": "Read LXC configuration" }, "PUT": { "name": "update_vm", "description": "Update LXC configuration" } } },
          { "path": "/nodes/{node}/lxc/{vmid}/pending", "info": { "GET": { "name": "vm_pending", "description": "Read LXC pending configuration changes" } } },
          { "path": "/nodes/{node}/lxc/{vmid}/clone", "info": { "POST": { "name": "clone_vm", "description": "Clone LXC container or template" } } },
          { "path": "/nodes/{node}/lxc/{vmid}/resize", "info": { "PUT": { "name": "resize_vm", "description": "Grow LXC rootfs disk" } } },
          { "path": "/nodes/{node}/lxc/{vmid}/migrate", "info": { "POST": { "name": "migrate_vm", "description": "Migrate LXC container" } } },
          { "path": "/nodes/{node}/lxc/{vmid}/snapshot", "info": { "GET": { "name": "list", "description": "List LXC snapshots" }, "POST": { "name": "snapshot", "description": "Create LXC snapshot" } } },
          { "path": "/nodes/{node}/lxc/{vmid}/snapshot/{snapname}", "info": { "DELETE": { "name": "delsnapshot", "description": "Delete LXC snapshot" } } },
          { "path": "/nodes/{node}/lxc/{vmid}/snapshot/{snapname}/rollback", "info": { "POST": { "name": "rollback", "description": "Rollback LXC snapshot" } } },
          { "path": "/nodes/{node}/lxc/{vmid}/firewall/options", "info": { "GET": { "name": "get_options", "description": "Read LXC firewall options" }, "PUT": { "name": "set_options", "description": "Update LXC firewall options" } } },
          { "path": "/nodes/{node}/lxc/{vmid}/firewall/rules", "info": { "GET": { "name": "get_rules", "description": "List LXC firewall rules" }, "POST": { "name": "create_rule", "description": "Create LXC firewall rule" } } },
          { "path": "/nodes/{node}/lxc/{vmid}/firewall/rules/{pos}", "info": { "GET": { "name": "get_rule", "description": "Read LXC firewall rule" }, "PUT": { "name": "update_rule", "description": "Update LXC firewall rule" }, "DELETE": { "name": "delete_rule", "description": "Delete LXC firewall rule" } } },
          { "path": "/nodes/{node}/lxc/{vmid}/firewall/aliases", "info": { "GET": { "name": "get_aliases", "description": "List LXC firewall IP aliases" } } },
          { "path": "/nodes/{node}/lxc/{vmid}/firewall/ipset", "info": { "GET": { "name": "ipset_index", "description": "List LXC firewall IPSets" } } },
          { "path": "/nodes/{node}/lxc/{vmid}/firewall/ipset/{name}", "info": { "GET": { "name": "get_ipset", "description": "List LXC firewall IPSet CIDR entries" } } }
        ]
      }
    ]
  }
];
