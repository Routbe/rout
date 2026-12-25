use rout_stateright_models::{AbModel, ArcModel, WitnessModel};
use stateright::{Checker, Model};

fn main() {
    let ab = AbModel {
        mutant_mark_good_on_boot: false,
    }
    .checker()
    .spawn_bfs()
    .join();
    ab.assert_properties();
    println!(
        "stateright A/B rollback: {} states, properties hold",
        ab.unique_state_count()
    );
    let w = WitnessModel {
        mutant_cosign_fork: false,
    }
    .checker()
    .spawn_bfs()
    .join();
    w.assert_properties();
    println!(
        "stateright witness quorum: {} states, properties hold",
        w.unique_state_count()
    );
    let arc = ArcModel {
        mutant_ignore_tamper: false,
    }
    .checker()
    .spawn_bfs()
    .join();
    arc.assert_properties();
    println!(
        "stateright ARC chain: {} states, properties hold",
        arc.unique_state_count()
    );
}
