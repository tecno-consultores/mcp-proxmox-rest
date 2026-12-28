// SPDX-License-Identifier: MIT
// Clean-room non-AGPL Proxmox Backup Server nested API schema tree fixture (REQ-070, REQ-121)
const apiSchema = [
  {
    "path": "/version",
    "info": { "GET": { "name": "get_version", "description": "Read PBS API version" } }
  },
  {
    "path": "/status",
    "info": { "GET": { "name": "index", "description": "PBS status index" } },
    "children": [
      { "path": "/status/datastore-usage", "info": { "GET": { "name": "datastore_status", "description": "Read PBS datastore usage statistics" } } },
      { "path": "/status/metrics", "info": { "GET": { "name": "metrics", "description": "Read PBS metrics" } } }
    ]
  },
  {
    "path": "/admin",
    "info": { "GET": { "name": "index", "description": "PBS admin index" } },
    "children": [
      {
        "path": "/admin/datastore",
        "info": { "GET": { "name": "list_datastores", "description": "List PBS datastores" } },
        "children": [
          { "path": "/admin/datastore/{store}/status", "info": { "GET": { "name": "status", "description": "Read datastore capacity and counts" } } },
          { "path": "/admin/datastore/{store}/gc", "info": { "GET": { "name": "garbage_collection_status", "description": "Read garbage collection status" }, "POST": { "name": "start_garbage_collection", "description": "Start garbage collection" } } },
          { "path": "/admin/datastore/{store}/snapshots", "info": { "GET": { "name": "list_snapshots", "description": "List datastore backup snapshots" } } },
          { "path": "/admin/datastore/{store}/namespace", "info": { "GET": { "name": "list_namespaces", "description": "List datastore backup namespaces" } } },
          { "path": "/admin/datastore/{store}/groups", "info": { "GET": { "name": "list_groups", "description": "List datastore backup groups" } } },
          { "path": "/admin/datastore/{store}/verify", "info": { "POST": { "name": "verify", "description": "Run datastore verification job" } } },
          { "path": "/admin/datastore/{store}/prune", "info": { "POST": { "name": "prune", "description": "Run datastore prune" } } }
        ]
      },
      { "path": "/admin/verify", "info": { "GET": { "name": "list_verification_jobs", "description": "List verification jobs and last status" } } },
      { "path": "/admin/verify/{id}/run", "info": { "POST": { "name": "run_verification_job", "description": "Trigger verification job by ID" } } },
      { "path": "/admin/prune", "info": { "GET": { "name": "list_prune_jobs", "description": "List prune jobs and last status" } } },
      { "path": "/admin/sync", "info": { "GET": { "name": "list_sync_jobs", "description": "List sync jobs and last status" } } }
    ]
  },
  {
    "path": "/config",
    "info": { "GET": { "name": "index", "description": "PBS configuration index" } },
    "children": [
      { "path": "/config/datastore", "info": { "GET": { "name": "list_datastores", "description": "Read datastore configuration" } } },
      { "path": "/config/verify", "info": { "GET": { "name": "list_verification_jobs", "description": "Read verification job definitions" } } },
      { "path": "/config/prune", "info": { "GET": { "name": "list_prune_jobs", "description": "Read prune job definitions" } } },
      { "path": "/config/sync", "info": { "GET": { "name": "list_sync_jobs", "description": "Read sync job definitions" } } },
      { "path": "/config/remote", "info": { "GET": { "name": "list_remotes", "description": "List configured PBS remotes" } } }
    ]
  },
  {
    "path": "/access",
    "info": { "GET": { "name": "index", "description": "PBS access control index" } },
    "children": [
      { "path": "/access/users", "info": { "GET": { "name": "list_users", "description": "List PBS users" } } },
      { "path": "/access/acl", "info": { "GET": { "name": "read_acl", "description": "Read PBS ACLs" } } }
    ]
  },
  {
    "path": "/nodes",
    "info": { "GET": { "name": "index", "description": "PBS nodes index" } },
    "children": [
      { "path": "/nodes/{node}/status", "info": { "GET": { "name": "get_status", "description": "Read PBS host status" } } },
      { "path": "/nodes/{node}/certificates/info", "info": { "GET": { "name": "info", "description": "List PBS TLS certificates" } } },
      { "path": "/nodes/{node}/apt/versions", "info": { "GET": { "name": "get_versions", "description": "Read installed PBS package versions" } } },
      { "path": "/nodes/{node}/tasks", "info": { "GET": { "name": "list_tasks", "description": "List PBS host tasks" } } },
      { "path": "/nodes/{node}/tasks/{upid}/status", "info": { "GET": { "name": "get_task_status", "description": "Read PBS UPID task status" } } },
      { "path": "/nodes/{node}/tasks/{upid}/log", "info": { "GET": { "name": "read_task_log", "description": "Read PBS UPID task log" } } }
    ]
  }
];
