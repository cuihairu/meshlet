use super::*;

fn service() -> ProxyConfig {
    ProxyConfig {
        id: "oneapi".into(),
        name: "OneAPI".into(),
        kind: "http".into(),
        target: "https://oneapi.example.com".into(),
        listen_port: 13000,
        enabled: true,
        advertise: true,
        access_mode: AccessMode::default(),
        allow_ips: vec![],
        bindings: BTreeMap::new(),
    }
}
fn peer(ip: &str, id: &str) -> ServicePeer {
    ServicePeer {
        device_id: meshlet_domain::DeviceId(id.into()),
        name: "office".into(),
        public_key: "key".into(),
        virtual_ipv4: ip.parse().unwrap(),
        host_info: None,
    }
}

#[test]
fn switch_is_independent_of_enable_and_does_not_destroy_choices() {
    let mut s = service();
    let a = peer("10.240.0.3", "a");
    let b = peer("10.240.0.4", "b");
    assert_eq!(s.access_mode, AccessMode::AllMesh);
    assert!(s.permits(&a) && s.permits(&b));
    s.access_mode = AccessMode::Allowlist;
    assert!(!s.permits(&a));
    assert!(s.advertisement().is_none());
    s.allow_ips = vec!["10.240.0.3/32".into(), "10.240.1.0/24".into()];
    assert!(s.build(None, None).is_err());
    s.bindings.insert(a.virtual_ipv4, "a".into());
    assert!(s
        .build(None, Some("10.240.0.0/24".parse().unwrap()))
        .is_err());
    assert!(s
        .build(None, Some("10.240.0.0/16".parse().unwrap()))
        .is_ok());
    assert!(s.permits(&a));
    assert!(!s.permits(&b));
    assert!(!s.permits(&peer("10.240.0.3", "reassigned")));
    assert!(s.permits(&peer("10.240.1.7", "new")));
    let wire = serde_json::to_string(&s.advertisement().unwrap()).unwrap();
    assert!(!wire.contains("example.com"));
    assert!(wire.contains("10.240.0.3"));
    s.access_mode = AccessMode::AllMesh;
    assert!(s.permits(&b));
    let ad = s.advertisement().unwrap();
    assert!(ad.allow_ips.is_empty() && ad.bindings.is_empty());
    assert_eq!(s.bindings.len(), 1);
    s.advertise = false;
    assert!(s.advertisement().is_none());
    s.advertise = true;
    s.enabled = false;
    assert!(s.advertisement().is_none());
}

#[test]
fn registry_persists_without_partial_replacement() {
    let root = std::env::temp_dir().join(format!(
        "meshlet-proxy-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&root).unwrap();
    let path = root.join(PROXY_FILE);
    assert!(ProxyRegistry::read(&path).unwrap().is_none());
    let mut s = service();
    s.access_mode = AccessMode::Allowlist;
    s.allow_ips.push("10.0.0.4".into());
    s.bindings
        .insert("10.0.0.4".parse().unwrap(), "id-4".into());
    let mut reg = ProxyRegistry {
        owner: ProxyOwner {
            network_id: "net".into(),
            device_id: "publisher".into(),
        },
        proxy_services: vec![s.clone()],
    };
    reg.save(&path).unwrap();
    assert!(ProxyRegistry::read(&path).unwrap().unwrap() == reg);
    reg.proxy_services.push(s.clone());
    assert!(reg.save(&path).is_err());
    assert_eq!(
        ProxyRegistry::read(&path)
            .unwrap()
            .unwrap()
            .proxy_services
            .len(),
        1
    );
    reg.proxy_services.clear();
    reg.save(&path).unwrap();
    assert!(ProxyRegistry::read(&path).unwrap().unwrap() == reg);
    fs::remove_file(&path).unwrap();
    fs::remove_dir(&root).unwrap();
}

#[test]
fn invalid_or_recursive_config_is_not_activated() {
    let mut s = service();
    s.target = "http://10.0.0.4:13000".into();
    assert!(s.build(Some("10.0.0.4".parse().unwrap()), None).is_err());
    s.allow_ips.push("10.0.0.4/24".into());
    assert!(s.build(None, None).is_err());
    let mut json = serde_json::to_value(service()).unwrap();
    json["access_mode"] = "unknown".into();
    assert!(serde_json::from_value::<ProxyConfig>(json).is_err());
}
