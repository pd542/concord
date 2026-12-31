use concord_common::nettype;

use super::*;

#[test]
fn network_group_switches_on_carrier_and_holds_on_unknown() {
    nettype::clear_override();
    let rig = Rig::new(
        "proxies:\n  - {name: ct, type: direct}\n  - {name: d, type: direct}\n\
         proxy-groups:\n  - name: net\n    type: network\n    network:\n      cellular-telecom: [ct]\n      cellular-unicom: [d]\n      wifi: [d]\n      default: [ct]\n",
    );
    let now = || match rig.out.profile_node("net") {
        Some(crate::Node::Group(group)) => {
            assert_eq!(group.type_name(), "Network");
            assert!(!group.is_selectable());
            let flow = crate::outbounds::dummy_flow(Address::new("example.com", 443), Network::Tcp);
            group.now(&flow)
        }
        _ => panic!("network group missing"),
    };

    nettype::set_override("wifi", "", 600);
    assert_eq!(now(), "d");

    nettype::set_override("cellular", "telecom", 600);
    assert_eq!(now(), "ct");

    // 运营商上报暂时变成只有 cellular（没读出 MCC+MNC）：必须保持 ct，不能落 default。
    nettype::set_override("cellular", "", 600);
    assert_eq!(now(), "ct");

    nettype::set_override("cellular", "unicom", 600);
    assert_eq!(now(), "d");

    // 丢失具体运营商时保持上一次的 d。
    nettype::set_override("cellular", "", 600);
    assert_eq!(now(), "d");

    nettype::set_override("cellular", "telecom", 600);
    assert_eq!(now(), "ct");

    nettype::clear_override();
}
