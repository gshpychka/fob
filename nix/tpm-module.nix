{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.fob-tpm;
  worker = pkgs.callPackage ./tpm-key-broker.nix { };
  socket = "/run/fob-tpm/broker.sock";
  device = "/dev/tpmrm0";
in
{
  options.services.fob-tpm = {
    enable = lib.mkEnableOption "user-bound Fob TPM operations through a restricted Unix socket";
    user = lib.mkOption {
      type = lib.types.strMatching "[a-zA-Z_][a-zA-Z0-9_.-]*";
      example = "alice";
      description = "Local account authorized to enroll and use Fob TPM identities.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = config.users.users ? ${cfg.user} && cfg.user != "fob-tpm" && cfg.user != "root";
        message = "services.fob-tpm.user must name a separate unprivileged local account.";
      }
    ];

    security.tpm2.enable = true;
    environment.etc."fob/tpm-broker".text = "v1\n";
    users.users.fob-tpm = {
      isSystemUser = true;
      group = "fob-tpm";
    };
    users.groups.fob-tpm = { };

    systemd.tmpfiles.rules = [ "d /run/fob-tpm 0755 root root -" ];
    systemd.sockets.fob-tpm = {
      description = "Fob TPM broker socket";
      wantedBy = [ "sockets.target" ];
      socketConfig = {
        ListenStream = socket;
        Accept = true;
        DirectoryMode = "0755";
        SocketUser = cfg.user;
        SocketGroup = "root";
        SocketMode = "0600";
        MaxConnections = 16;
        MaxConnectionsPerSource = 8;
        RemoveOnStop = true;
      };
    };

    systemd.services."fob-tpm@" = {
      description = "Fob TPM broker connection";
      unitConfig.CollectMode = "inactive-or-failed";
      serviceConfig = {
        # Previously issued tickets carry no HPKE context. Bind them to their
        # original purpose. New tickets authenticate their own context.
        ExecStart = "${lib.getExe worker} ${cfg.user} age-encryption.org/p256tagv2";
        StandardInput = "socket";
        StandardOutput = "null";
        StandardError = "journal";
        User = "fob-tpm";
        Group = "fob-tpm";
        SupplementaryGroups = [ config.security.tpm2.tssGroup ];
        StateDirectory = "fob-tpm";
        StateDirectoryMode = "0700";
        UMask = "0077";
        RuntimeMaxSec = 30;
        LimitCORE = 0;
        MemoryMax = "96M";
        TasksMax = 32;

        PrivateUsers = false; # Check the connecting process's host UID.
        PrivateDevices = true;
        BindPaths = [ device ];
        DeviceAllow = [ "${device} rw" ];
        PrivateTmp = true;
        PrivateNetwork = true;
        RestrictAddressFamilies = [ "AF_UNIX" ];
        CapabilityBoundingSet = "";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ProtectClock = true;
        ProtectHostname = true;
        ProtectKernelLogs = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectControlGroups = true;
        ProcSubset = "pid";
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [
          "@system-service"
          "~@privileged @resources"
        ];
      };
    };
  };
}
