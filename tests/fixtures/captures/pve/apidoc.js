// Sanitized Proxmox PVE API schema extract (REQ-070)
const apiSchema = [
  {
    "path": "/version",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /version"
      }
    }
  },
  {
    "path": "/access/users",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /access/users"
      }
    }
  },
  {
    "path": "/access/tfa",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /access/tfa"
      }
    }
  },
  {
    "path": "/access/acl",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /access/acl"
      }
    }
  },
  {
    "path": "/cluster/status",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /cluster/status"
      }
    }
  },
  {
    "path": "/cluster/resources",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /cluster/resources"
      }
    }
  },
  {
    "path": "/cluster/tasks",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /cluster/tasks"
      }
    }
  },
  {
    "path": "/cluster/options",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /cluster/options"
      }
    }
  },
  {
    "path": "/cluster/config/nodes",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /cluster/config/nodes"
      }
    }
  },
  {
    "path": "/cluster/backup-info/not-backed-up",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /cluster/backup-info/not-backed-up"
      }
    }
  },
  {
    "path": "/cluster/firewall/options",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /cluster/firewall/options"
      }
    }
  },
  {
    "path": "/cluster/firewall/rules",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /cluster/firewall/rules"
      }
    }
  },
  {
    "path": "/cluster/ha/status/current",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /cluster/ha/status/current"
      }
    }
  },
  {
    "path": "/cluster/notifications/targets",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /cluster/notifications/targets"
      }
    }
  },
  {
    "path": "/nodes",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /nodes"
      }
    }
  },
  {
    "path": "/nodes/{node}/certificates/info",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /nodes/{node}/certificates/info"
      }
    }
  },
  {
    "path": "/nodes/{node}/apt/update",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /nodes/{node}/apt/update"
      }
    }
  },
  {
    "path": "/nodes/{node}/apt/versions",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /nodes/{node}/apt/versions"
      }
    }
  },
  {
    "path": "/nodes/{node}/network",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /nodes/{node}/network"
      }
    }
  },
  {
    "path": "/nodes/{node}/ceph/status",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /nodes/{node}/ceph/status"
      }
    }
  },
  {
    "path": "/nodes/{node}/disks/zfs",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /nodes/{node}/disks/zfs"
      }
    }
  },
  {
    "path": "/nodes/{node}/disks/list",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /nodes/{node}/disks/list"
      }
    }
  },
  {
    "path": "/nodes/{node}/tasks",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /nodes/{node}/tasks"
      }
    }
  },
  {
    "path": "/nodes/{node}/tasks/{upid}/status",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /nodes/{node}/tasks/{upid}/status"
      }
    }
  },
  {
    "path": "/nodes/{node}/tasks/{upid}/log",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /nodes/{node}/tasks/{upid}/log"
      }
    }
  },
  {
    "path": "/nodes/{node}/qemu/{vmid}/config",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /nodes/{node}/qemu/{vmid}/config"
      }
    }
  },
  {
    "path": "/nodes/{node}/qemu/{vmid}/snapshot",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /nodes/{node}/qemu/{vmid}/snapshot"
      }
    }
  },
  {
    "path": "/nodes/{node}/qemu/{vmid}/firewall/options",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /nodes/{node}/qemu/{vmid}/firewall/options"
      }
    }
  },
  {
    "path": "/nodes/{node}/lxc/{vmid}/config",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /nodes/{node}/lxc/{vmid}/config"
      }
    }
  },
  {
    "path": "/nodes/{node}/lxc/{vmid}/snapshot",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /nodes/{node}/lxc/{vmid}/snapshot"
      }
    }
  },
  {
    "path": "/nodes/{node}/lxc/{vmid}/firewall/options",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /nodes/{node}/lxc/{vmid}/firewall/options"
      }
    }
  }
];
