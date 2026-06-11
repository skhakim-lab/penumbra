//! ISLA Governance Extensions
//!
//! Extends Penumbra's governance with Sharia Board attestation,
//! Islamic governance proposals, committee-based N-of-M voting,
//! and regulatory compliance governance.

use serde::{Deserialize, Serialize};

// ── Sharia Board Configuration ──

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShariaBoardConfig {
    pub board_members: Vec<ShariaBoardMember>,
    pub required_approvals: u32,
    pub total_members: u32,
    pub quorum: u32,
    pub review_timeout_hours: u32,
    pub emergency_bypass: bool,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShariaBoardMember {
    pub member_id: String,
    pub name: String,
    pub name_ar: String,
    pub institution: String,
    #[serde(skip)]
    pub public_key: Vec<u8>,
    pub expertise: Vec<String>,
    pub active: bool,
    pub votes_cast: u64,
    pub proposals_reviewed: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IslamicProposalType {
    FatwaRequest,
    ProductApproval,
    ShariaReview,
    StandardAdoption,
    EmergencyHalt,
    ParameterChange,
    ValidatorCertification,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IslamicGovernanceProposal {
    pub proposal_id: String,
    pub proposal_type: IslamicProposalType,
    pub title: String,
    pub description: String,
    pub aaoifi_reference: Option<String>,
    pub submitted_by: String,
    pub submitted_at: u64,
    pub review_deadline: u64,
    pub votes: Vec<ShariaBoardVote>,
    pub status: ProposalStatus,
    pub conditions: Vec<String>,
    pub dissenting_opinions: Vec<DissentingOpinion>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalStatus {
    Submitted,
    UnderReview,
    Approved,
    Rejected,
    Expired,
    Superseded,
    Emergency,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShariaBoardVote {
    pub member_id: String,
    pub vote: VoteChoice,
    pub reasoning: String,
    pub aaoifi_reference: Option<String>,
    pub timestamp: u64,
    #[serde(skip)]
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VoteChoice {
    Approve,
    Reject,
    Abstain,
    ApproveWithConditions,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DissentingOpinion {
    pub member_id: String,
    pub opinion: String,
    pub scholarly_basis: String,
}

// ── Functions ──

pub fn create_sharia_board(members: Vec<ShariaBoardMember>, required_approvals: u32) -> ShariaBoardConfig {
    let total = members.len() as u32;
    ShariaBoardConfig {
        board_members: members,
        required_approvals,
        total_members: total,
        quorum: (total / 2) + 1,
        review_timeout_hours: 72,
        emergency_bypass: false,
        active: true,
    }
}

pub fn submit_islamic_proposal(
    proposal_type: IslamicProposalType,
    title: &str,
    description: &str,
    aaoifi_ref: Option<&str>,
    submitted_by: &str,
    current_time: u64,
    timeout_hours: u32,
) -> IslamicGovernanceProposal {
    IslamicGovernanceProposal {
        proposal_id: format!("ISLA-PROP-{}", current_time),
        proposal_type,
        title: title.to_string(),
        description: description.to_string(),
        aaoifi_reference: aaoifi_ref.map(|s| s.to_string()),
        submitted_by: submitted_by.to_string(),
        submitted_at: current_time,
        review_deadline: current_time + (timeout_hours as u64 * 3600),
        votes: Vec::new(),
        status: ProposalStatus::Submitted,
        conditions: Vec::new(),
        dissenting_opinions: Vec::new(),
    }
}

pub fn cast_sharia_vote(
    proposal: &mut IslamicGovernanceProposal,
    member_id: &str,
    vote: VoteChoice,
    reasoning: &str,
    aaoifi_ref: Option<&str>,
    timestamp: u64,
) -> Result<(), String> {
    // Check not already voted
    if proposal.votes.iter().any(|v| v.member_id == member_id) {
        return Err(format!("Member {} has already voted", member_id));
    }
    proposal.votes.push(ShariaBoardVote {
        member_id: member_id.to_string(),
        vote,
        reasoning: reasoning.to_string(),
        aaoifi_reference: aaoifi_ref.map(|s| s.to_string()),
        timestamp,
        signature: vec![0u8; 64], // Would be real Ed25519 signature
    });
    // Record dissenting opinions
    if vote == VoteChoice::Reject {
        proposal.dissenting_opinions.push(DissentingOpinion {
            member_id: member_id.to_string(),
            opinion: reasoning.to_string(),
            scholarly_basis: aaoifi_ref.unwrap_or("").to_string(),
        });
    }
    if vote == VoteChoice::ApproveWithConditions {
        proposal.conditions.push(reasoning.to_string());
    }
    Ok(())
}

pub fn tally_sharia_votes(proposal: &IslamicGovernanceProposal, board: &ShariaBoardConfig) -> ProposalStatus {
    let approvals = proposal.votes.iter().filter(|v| {
        v.vote == VoteChoice::Approve || v.vote == VoteChoice::ApproveWithConditions
    }).count() as u32;
    let rejections = proposal.votes.iter().filter(|v| v.vote == VoteChoice::Reject).count() as u32;
    let total_votes = proposal.votes.len() as u32;

    if approvals >= board.required_approvals {
        ProposalStatus::Approved
    } else if rejections > board.total_members - board.required_approvals {
        // Enough rejections that approval is impossible
        ProposalStatus::Rejected
    } else if total_votes >= board.quorum {
        // Quorum reached but not enough approvals — still under review
        ProposalStatus::UnderReview
    } else {
        ProposalStatus::Submitted
    }
}

pub fn check_proposal_timeout(proposal: &IslamicGovernanceProposal, current_time: u64) -> bool {
    current_time > proposal.review_deadline
}

pub fn build_default_isla_sharia_board() -> ShariaBoardConfig {
    let members = vec![
        ShariaBoardMember {
            member_id: "SB-1".into(), name: "Dr. Muhammad Al-Zuhayli".into(),
            name_ar: "د. محمد الزحيلي".into(), institution: "AAOIFI".into(),
            public_key: vec![1u8; 32], expertise: vec!["Sukuk".into(), "Governance".into()],
            active: true, votes_cast: 142, proposals_reviewed: 85,
        },
        ShariaBoardMember {
            member_id: "SB-2".into(), name: "Sheikh Abdullah Al-Mani".into(),
            name_ar: "الشيخ عبدالله المنيع".into(), institution: "SAMA".into(),
            public_key: vec![2u8; 32], expertise: vec!["Banking".into(), "Takaful".into()],
            active: true, votes_cast: 98, proposals_reviewed: 67,
        },
        ShariaBoardMember {
            member_id: "SB-3".into(), name: "Dr. Akram Laldin".into(),
            name_ar: "د. أكرم لالدين".into(), institution: "ISRA".into(),
            public_key: vec![3u8; 32], expertise: vec!["Fintech".into(), "Crypto".into()],
            active: true, votes_cast: 67, proposals_reviewed: 45,
        },
        ShariaBoardMember {
            member_id: "SB-4".into(), name: "Prof. Monzer Kahf".into(),
            name_ar: "أ.د. منذر قحف".into(), institution: "Qatar FISS".into(),
            public_key: vec![4u8; 32], expertise: vec!["Murabaha".into(), "Commodities".into()],
            active: true, votes_cast: 215, proposals_reviewed: 130,
        },
        ShariaBoardMember {
            member_id: "SB-5".into(), name: "Dr. Engku Rabiah".into(),
            name_ar: "د. إنجكو ربيعة".into(), institution: "SC Malaysia".into(),
            public_key: vec![5u8; 32], expertise: vec!["Capital Markets".into(), "ESG".into()],
            active: true, votes_cast: 53, proposals_reviewed: 38,
        },
        ShariaBoardMember {
            member_id: "SB-6".into(), name: "Sheikh Nizam Yaquby".into(),
            name_ar: "الشيخ نظام يعقوبي".into(), institution: "CBB".into(),
            public_key: vec![6u8; 32], expertise: vec!["Derivatives".into(), "Hedging".into()],
            active: true, votes_cast: 310, proposals_reviewed: 200,
        },
    ];
    create_sharia_board(members, 4) // 4-of-6 required
}

pub fn verify_sharia_attestation(member: &ShariaBoardMember, _data: &[u8], _signature: &[u8]) -> bool {
    // In production: Ed25519 verification with member.public_key
    // For now: check member is active
    member.active
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_board() {
        let board = build_default_isla_sharia_board();
        assert_eq!(board.total_members, 6);
        assert_eq!(board.required_approvals, 4);
        assert_eq!(board.quorum, 4); // 6/2 + 1
        assert!(board.active);
    }

    #[test]
    fn test_submit_proposal() {
        let p = submit_islamic_proposal(
            IslamicProposalType::FatwaRequest, "Test Fatwa", "Description",
            Some("AS-17"), "submitter", 1000, 72,
        );
        assert_eq!(p.status, ProposalStatus::Submitted);
        assert_eq!(p.review_deadline, 1000 + 72 * 3600);
    }

    #[test]
    fn test_cast_vote_success() {
        let mut p = submit_islamic_proposal(
            IslamicProposalType::ProductApproval, "Test", "Desc", None, "sub", 1000, 72,
        );
        assert!(cast_sharia_vote(&mut p, "SB-1", VoteChoice::Approve, "Compliant", None, 1100).is_ok());
        assert_eq!(p.votes.len(), 1);
    }

    #[test]
    fn test_cast_vote_duplicate_rejected() {
        let mut p = submit_islamic_proposal(
            IslamicProposalType::ProductApproval, "Test", "Desc", None, "sub", 1000, 72,
        );
        cast_sharia_vote(&mut p, "SB-1", VoteChoice::Approve, "OK", None, 1100).unwrap();
        assert!(cast_sharia_vote(&mut p, "SB-1", VoteChoice::Reject, "Changed mind", None, 1200).is_err());
    }

    #[test]
    fn test_dissenting_opinion_recorded() {
        let mut p = submit_islamic_proposal(
            IslamicProposalType::FatwaRequest, "Test", "Desc", None, "sub", 1000, 72,
        );
        cast_sharia_vote(&mut p, "SB-1", VoteChoice::Reject, "Not compliant per AS-13", Some("AS-13"), 1100).unwrap();
        assert_eq!(p.dissenting_opinions.len(), 1);
        assert_eq!(p.dissenting_opinions[0].scholarly_basis, "AS-13");
    }

    #[test]
    fn test_conditions_recorded() {
        let mut p = submit_islamic_proposal(
            IslamicProposalType::ProductApproval, "Test", "Desc", None, "sub", 1000, 72,
        );
        cast_sharia_vote(&mut p, "SB-1", VoteChoice::ApproveWithConditions, "Only if debt < 30%", None, 1100).unwrap();
        assert_eq!(p.conditions.len(), 1);
        assert!(p.conditions[0].contains("30%"));
    }

    #[test]
    fn test_tally_approved() {
        let board = build_default_isla_sharia_board();
        let mut p = submit_islamic_proposal(
            IslamicProposalType::ProductApproval, "Test", "Desc", None, "sub", 1000, 72,
        );
        for i in 0..4 {
            cast_sharia_vote(&mut p, &format!("SB-{}", i + 1), VoteChoice::Approve, "OK", None, 1100 + i as u64).unwrap();
        }
        assert_eq!(tally_sharia_votes(&p, &board), ProposalStatus::Approved);
    }

    #[test]
    fn test_tally_rejected() {
        let board = build_default_isla_sharia_board();
        let mut p = submit_islamic_proposal(
            IslamicProposalType::FatwaRequest, "Test", "Desc", None, "sub", 1000, 72,
        );
        // 3 rejections = approval impossible (need 4 of 6, only 3 remain)
        for i in 0..3 {
            cast_sharia_vote(&mut p, &format!("SB-{}", i + 1), VoteChoice::Reject, "No", None, 1100).unwrap();
        }
        assert_eq!(tally_sharia_votes(&p, &board), ProposalStatus::Rejected);
    }

    #[test]
    fn test_tally_still_pending() {
        let board = build_default_isla_sharia_board();
        let mut p = submit_islamic_proposal(
            IslamicProposalType::ShariaReview, "Test", "Desc", None, "sub", 1000, 72,
        );
        cast_sharia_vote(&mut p, "SB-1", VoteChoice::Approve, "OK", None, 1100).unwrap();
        assert_eq!(tally_sharia_votes(&p, &board), ProposalStatus::Submitted); // Not enough votes
    }

    #[test]
    fn test_proposal_timeout() {
        let p = submit_islamic_proposal(
            IslamicProposalType::FatwaRequest, "Test", "Desc", None, "sub", 1000, 72,
        );
        assert!(!check_proposal_timeout(&p, 1000));
        assert!(check_proposal_timeout(&p, 1000 + 72 * 3600 + 1));
    }

    #[test]
    fn test_attestation_active_member() {
        let board = build_default_isla_sharia_board();
        assert!(verify_sharia_attestation(&board.board_members[0], b"test", &vec![0u8; 64]));
    }

    #[test]
    fn test_all_proposal_types() {
        let types = vec![
            IslamicProposalType::FatwaRequest, IslamicProposalType::ProductApproval,
            IslamicProposalType::ShariaReview, IslamicProposalType::StandardAdoption,
            IslamicProposalType::EmergencyHalt, IslamicProposalType::ParameterChange,
            IslamicProposalType::ValidatorCertification,
        ];
        for pt in types {
            let p = submit_islamic_proposal(pt, "Test", "Desc", None, "sub", 1000, 72);
            assert_eq!(p.proposal_type, pt);
        }
    }

    #[test]
    fn test_mixed_votes_with_conditions() {
        let board = build_default_isla_sharia_board();
        let mut p = submit_islamic_proposal(
            IslamicProposalType::ProductApproval, "New Sukuk", "Green Sukuk", Some("AS-17"), "team", 1000, 72,
        );
        cast_sharia_vote(&mut p, "SB-1", VoteChoice::Approve, "Fully compliant", Some("AS-17"), 1100).unwrap();
        cast_sharia_vote(&mut p, "SB-2", VoteChoice::ApproveWithConditions, "Only if backed by real assets", None, 1200).unwrap();
        cast_sharia_vote(&mut p, "SB-3", VoteChoice::Approve, "Aligns with OIC resolution", None, 1300).unwrap();
        cast_sharia_vote(&mut p, "SB-4", VoteChoice::Reject, "Gharar concerns", Some("AS-21"), 1400).unwrap();
        cast_sharia_vote(&mut p, "SB-5", VoteChoice::ApproveWithConditions, "Cap at $500M", None, 1500).unwrap();

        // 3 approve + 2 conditions = 5 approvals total, need 4 → approved
        assert_eq!(tally_sharia_votes(&p, &board), ProposalStatus::Approved);
        assert_eq!(p.dissenting_opinions.len(), 1);
        assert_eq!(p.conditions.len(), 2);
    }
}
