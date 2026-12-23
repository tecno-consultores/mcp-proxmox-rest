// Sanitized Proxmox PBS API schema extract (REQ-070)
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
    "path": "/admin/datastore",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /admin/datastore"
      }
    }
  },
  {
    "path": "/admin/datastore/{store}/status",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /admin/datastore/{store}/status"
      }
    }
  },
  {
    "path": "/admin/datastore/{store}/gc",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /admin/datastore/{store}/gc"
      }
    }
  },
  {
    "path": "/admin/datastore/{store}/snapshots",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /admin/datastore/{store}/snapshots"
      }
    }
  },
  {
    "path": "/admin/verify",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /admin/verify"
      }
    }
  },
  {
    "path": "/admin/prune",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /admin/prune"
      }
    }
  },
  {
    "path": "/config/verify",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /config/verify"
      }
    }
  },
  {
    "path": "/config/prune",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /config/prune"
      }
    }
  },
  {
    "path": "/config/sync",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /config/sync"
      }
    }
  },
  {
    "path": "/status/datastore-usage",
    "info": {
      "GET": {
        "name": "index",
        "description": "Official GET /status/datastore-usage"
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
  }
];
