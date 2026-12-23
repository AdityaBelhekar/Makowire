//! The file a tester sends back.
//!
//! Everything in it is a number or one of Makowire's own words. The types here have no
//! `String`, so nothing from a log can get in by mistake. Keep it that way.

use crate::text::count;
use std::fmt::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Yes,
    No,
    Unsure,
    /// No more questions.
    Stop,
}

/// None if it can't be understood, so that a typing mistake doesn't count.
pub fn answer(typed: &str) -> Option<Answer> {
    match typed.trim().to_lowercase().as_str() {
        "y" | "yes" => Some(Answer::Yes),
        "n" | "no" => Some(Answer::No),
        "" | "?" => Some(Answer::Unsure),
        "q" | "quit" => Some(Answer::Stop),
        _ => None,
    }
}

#[derive(Debug, Default)]
pub struct Rule {
    pub id: &'static str,
    pub alerts: usize,
    pub yes: usize,
    pub no: usize,
    pub unsure: usize,
}

impl Rule {
    pub fn add(&mut self, answer: Answer) {
        match answer {
            Answer::Yes => self.yes += 1,
            Answer::No => self.no += 1,
            Answer::Unsure => self.unsure += 1,
            Answer::Stop => {}
        }
    }
}

#[derive(Debug, Default)]
pub struct Source {
    pub name: &'static str,
    pub found: bool,
    pub files: u64,
    pub unreadable: usize,
    pub sessions: i64,
    pub events: i64,
    pub records: u64,
    pub not_understood: u64,
}

#[derive(Debug, Default)]
pub struct Feedback {
    pub rules: Vec<Rule>,
    pub sources: Vec<Source>,
    pub silenced: usize,
    pub seconds: u64,
}

impl Feedback {
    pub fn text(&self) -> String {
        let mut o = String::new();
        // Writing to a String can't fail.
        let _ = self.write(&mut o);
        o
    }

    fn write(&self, o: &mut String) -> std::fmt::Result {
        writeln!(o, "Makowire feedback")?;
        writeln!(o)?;
        writeln!(o, "Version: {}", env!("CARGO_PKG_VERSION"))?;
        writeln!(o, "System: {}", std::env::consts::OS)?;
        writeln!(o, "This scan: {}", count(self.seconds, "second"))?;
        for s in &self.sources {
            writeln!(o)?;
            if !s.found {
                writeln!(o, "{}: not found", s.name)?;
                continue;
            }
            writeln!(o, "{}:", s.name)?;
            writeln!(o, "  session files: {}", s.files)?;
            writeln!(o, "  files that could not be read: {}", s.unreadable)?;
            writeln!(o, "  sessions: {}", s.sessions)?;
            writeln!(o, "  events: {}", s.events)?;
            writeln!(o, "  records read: {}", s.records)?;
            writeln!(o, "  records not understood: {}", s.not_understood)?;
        }
        writeln!(o)?;
        writeln!(o, "Were the alerts worth seeing?")?;
        if self.rules.is_empty() {
            writeln!(o, "  no alerts")?;
        }
        for r in &self.rules {
            writeln!(
                o,
                "  {:7} {}: {} yes, {} no, {} not sure",
                r.id,
                count(r.alerts, "alert"),
                r.yes,
                r.no,
                r.unsure
            )?;
        }
        writeln!(o, "  silenced: {}", self.silenced)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_answers_and_ignores_typing_mistakes() {
        for (typed, wanted) in [
            ("Y\r\n", Some(Answer::Yes)),
            (" no ", Some(Answer::No)),
            ("\n", Some(Answer::Unsure)),
            ("q", Some(Answer::Stop)),
            ("my password is x", None),
        ] {
            assert_eq!(answer(typed), wanted, "{typed}");
        }
        let mut rule = Rule {
            id: "MW-002",
            alerts: 5,
            ..Default::default()
        };
        for typed in ["y", "n", "n", "", "q"] {
            rule.add(answer(typed).unwrap());
        }
        let text = Feedback {
            rules: vec![rule],
            ..Default::default()
        }
        .text();
        assert!(
            text.contains("MW-002  5 alerts: 1 yes, 2 no, 1 not sure"),
            "{text}"
        );
    }
}
