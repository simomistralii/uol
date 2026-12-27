//! Recursive-descent parser producing the canonical AST.

use crate::ast::*;
use crate::diag::{Diagnostic, Result};
use crate::keyword::canonical_builtin;
use crate::lexer::{lex, Tok, Token};

pub struct Parser {
    toks: Vec<Token>,
    pos: usize,
    /// how deeply the construct being parsed is nested: parentheses, operators,
    /// blocks. Every pass over the tree (checks, types, the interpreter, the
    /// backends) recurses over it, so a source nested past `MAX_DEPTH` is
    /// refused here (`UOL-PARSE-013`) rather than exhausting the stack later.
    depth: usize,
}

/// The deepest nesting a source may have. A long sum such as `a + b + ... + z`
/// nests one level per operator, so this is also the longest chain of one
/// operator in one expression.
pub const MAX_DEPTH: usize = 1000;

pub fn parse(src: &str) -> Result<Program> {
    let toks = lex(src)?;
    let mut p = Parser { toks, pos: 0, depth: 0 };
    p.parse_program()
}

impl Parser {
    fn peek(&self) -> &Tok {
        &self.toks[self.pos.min(self.toks.len() - 1)].tok
    }

    fn peek_at(&self, n: usize) -> &Tok {
        &self.toks[(self.pos + n).min(self.toks.len() - 1)].tok
    }

    fn line(&self) -> usize {
        self.toks[self.pos.min(self.toks.len() - 1)].line
    }

    fn col(&self) -> usize {
        self.toks[self.pos.min(self.toks.len() - 1)].col
    }

    fn advance(&mut self) -> Token {
        let t = self.toks[self.pos.min(self.toks.len() - 1)].clone();
        if self.pos < self.toks.len() - 1 {
            self.pos += 1;
        }
        t
    }

    fn check_punct(&self, p: &str) -> bool {
        matches!(self.peek(), Tok::Punct(x) if *x == p)
    }

    fn eat_punct(&mut self, p: &str) -> bool {
        if self.check_punct(p) {
            self.advance();
            true
        } else {
            false
        }
    }

    fn expect_punct(&mut self, p: &str) -> Result<()> {
        if self.eat_punct(p) {
            Ok(())
        } else {
            Err(Diagnostic::new(
                "UOL-PARSE-001",
                format!("expected {:?}, found {}", p, describe(self.peek())),
                self.line(),
                self.col(),
            ))
        }
    }

    fn check_kw(&self, k: &str) -> bool {
        matches!(self.peek(), Tok::Kw(x) if *x == k)
    }

    fn eat_kw(&mut self, k: &str) -> bool {
        if self.check_kw(k) {
            self.advance();
            true
        } else {
            false
        }
    }

    fn expect_kw(&mut self, k: &str) -> Result<()> {
        if self.eat_kw(k) {
            Ok(())
        } else {
            Err(Diagnostic::new(
                "UOL-PARSE-002",
                format!("expected keyword {}, found {}", k, describe(self.peek())),
                self.line(),
                self.col(),
            ))
        }
    }

    /// An agent's name: a name, or `watch`, the specification's agent that
    /// shares its name with the builtin (in every language's spelling).
    fn agent_name(&mut self) -> Result<String> {
        if self.check_kw("WATCH") {
            self.advance();
            return Ok("watch".to_string());
        }
        self.expect_ident()
    }

    fn expect_ident(&mut self) -> Result<String> {
        match self.peek().clone() {
            Tok::Ident(name) => {
                self.advance();
                Ok(name)
            }
            other => Err(Diagnostic::new(
                "UOL-PARSE-003",
                format!("expected a name, found {}", describe(&other)),
                self.line(),
                self.col(),
            )),
        }
    }

    fn expect_string(&mut self) -> Result<String> {
        match self.peek().clone() {
            Tok::Str(s) => {
                self.advance();
                Ok(s)
            }
            other => Err(Diagnostic::new(
                "UOL-PARSE-004",
                format!("expected a string literal, found {}", describe(&other)),
                self.line(),
                self.col(),
            )),
        }
    }

    fn parse_program(&mut self) -> Result<Program> {
        let mut body = Vec::new();
        while !matches!(self.peek(), Tok::Eof) {
            body.push(self.parse_stmt()?);
        }
        let mode = body.iter().find_map(|s| match s {
            Stmt::Mode(m, _) => Some(m.clone()),
            _ => None,
        });
        let entropy = body.iter().find_map(|s| match s {
            Stmt::Entropy { kind, arg, test_only, .. } => Some(EntropyDecl {
                kind: kind.clone(),
                arg: arg.clone(),
                test_only: *test_only,
            }),
            _ => None,
        });
        Ok(Program { body, mode, entropy })
    }

    /// One more level of nesting, refused past `MAX_DEPTH`. The caller gives
    /// the level back with `leave`.
    fn enter(&mut self) -> Result<()> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(Diagnostic::new(
                "UOL-PARSE-013",
                format!("this is nested more than {} deep", MAX_DEPTH),
                self.line(),
                self.col(),
            )
            .with_hint("name a part of it with let, or add a long list of terms in a loop"));
        }
        Ok(())
    }

    fn leave(&mut self, levels: usize) {
        self.depth -= levels;
    }

    fn parse_block(&mut self) -> Result<Vec<Stmt>> {
        self.enter()?;
        let out = self.parse_block_inner();
        self.leave(1);
        out
    }

    fn parse_block_inner(&mut self) -> Result<Vec<Stmt>> {
        let mut out = Vec::new();
        while !self.check_kw("END")
            && !self.check_kw("ELSE")
            && !self.check_kw("CATCH")
            && !self.check_punct("}")
            && !matches!(self.peek(), Tok::Eof)
        {
            out.push(self.parse_stmt()?);
        }
        Ok(out)
    }

    /// `@secret`, `@capability(wallet.sign)`, `@zone(secure)`, `@test-only`.
    fn parse_annotations(&mut self) -> Result<Vec<String>> {
        let mut out = Vec::new();
        while self.check_punct("@") {
            self.advance();
            let name = self.expect_ident()?;
            let mut text = name.clone();
            if self.eat_punct("(") {
                let mut args = Vec::new();
                while !self.check_punct(")") {
                    match self.peek().clone() {
                        Tok::Ident(v) => {
                            self.advance();
                            args.push(v);
                        }
                        Tok::Str(v) => {
                            self.advance();
                            // as the lexer reads it back, so `uol fmt` keeps it
                            args.push(crate::lexer::quote(&v));
                        }
                        Tok::Punct(".") => {
                            self.advance();
                            args.push(".".to_string());
                        }
                        other => {
                            return Err(Diagnostic::new(
                                "UOL-PARSE-010",
                                format!("unexpected {} in an annotation argument", describe(&other)),
                                self.line(),
                                self.col(),
                            ))
                        }
                    }
                }
                self.expect_punct(")")?;
                text = format!("{}({})", name, args.join(""));
            }
            if name == "test" && self.check_punct("-") {
                // @test-only
                self.advance();
                let rest = self.expect_ident()?;
                text = format!("test-{}", rest);
            }
            out.push(text);
        }
        Ok(out)
    }

    fn parse_stmt(&mut self) -> Result<Stmt> {
        let line = self.line();
        if self.check_punct("@") {
            let annotations = self.parse_annotations()?;
            return match self.peek().clone() {
                Tok::Kw("LET") => {
                    self.advance();
                    let name = self.expect_ident()?;
                    let mut ty = None;
                    if self.eat_punct(":") {
                        ty = Some(self.expect_ident()?);
                    }
                    self.expect_punct("=")?;
                    let value = self.parse_expr()?;
                    self.eat_punct(";");
                    Ok(Stmt::Let { name, ty, value, annotations, line })
                }
                Tok::Kw("ENTROPY") => {
                    self.advance();
                    let kind = self.expect_ident()?;
                    let mut arg = None;
                    if self.eat_punct("(") {
                        if !self.check_punct(")") {
                            arg = Some(self.expect_string()?);
                        }
                        self.expect_punct(")")?;
                    }
                    self.eat_punct(";");
                    let test_only = annotations.iter().any(|a| a == "test-only");
                    Ok(Stmt::Entropy { kind, arg, test_only, line })
                }
                Tok::Kw("FN") => {
                    self.advance();
                    let name = self.expect_ident()?;
                    self.expect_punct("(")?;
                    let mut params = Vec::new();
                    if !self.check_punct(")") {
                        loop {
                            let pname = self.expect_ident()?;
                            let mut pty = None;
                            if self.eat_punct(":") {
                                pty = Some(self.expect_ident()?);
                            }
                            params.push((pname, pty));
                            if !self.eat_punct(",") {
                                break;
                            }
                        }
                    }
                    self.expect_punct(")")?;
                    let mut ret = None;
                    if self.eat_punct(":") {
                        ret = Some(self.expect_ident()?);
                    }
                    let body = self.parse_block()?;
                    self.expect_kw("END")?;
                    Ok(Stmt::Fn { name, params, ret, body, annotations, line })
                }
                other => Err(Diagnostic::new(
                    "UOL-PARSE-011",
                    format!("an annotation must precede let or fn, found {}", describe(&other)),
                    line,
                    self.col(),
                )),
            };
        }
        match self.peek().clone() {
            Tok::Kw("LET") => {
                self.advance();
                let name = self.expect_ident()?;
                let mut ty = None;
                if self.eat_punct(":") {
                    ty = Some(self.expect_ident()?);
                }
                self.expect_punct("=")?;
                let value = self.parse_expr()?;
                self.eat_punct(";");
                Ok(Stmt::Let { name, ty, value, annotations: Vec::new(), line })
            }
            Tok::Kw("IF") => {
                self.advance();
                let cond = self.parse_expr()?;
                self.expect_kw("THEN")?;
                let then_body = self.parse_block()?;
                let else_body = if self.eat_kw("ELSE") { self.parse_block()? } else { Vec::new() };
                self.expect_kw("END")?;
                Ok(Stmt::If { cond, then_body, else_body, line })
            }
            Tok::Kw("WHILE") => {
                self.advance();
                let cond = self.parse_expr()?;
                // `invariant e` and `variant e` may come in either order
                let mut invariant = None;
                let mut variant = None;
                loop {
                    if self.check_kw("INVARIANT") && invariant.is_none() {
                        self.advance();
                        invariant = Some(self.parse_expr()?);
                    } else if self.check_kw("VARIANT") && variant.is_none() {
                        self.advance();
                        variant = Some(self.parse_expr()?);
                    } else {
                        break;
                    }
                }
                self.expect_kw("DO")?;
                let body = self.parse_block()?;
                self.expect_kw("END")?;
                Ok(Stmt::While { cond, body, invariant, variant, line })
            }
            Tok::Kw("FOR") => {
                self.advance();
                let var = self.expect_ident()?;
                self.expect_kw("IN")?;
                let iter = self.parse_expr()?;
                self.expect_kw("DO")?;
                let body = self.parse_block()?;
                self.expect_kw("END")?;
                Ok(Stmt::For { var, iter, body, line })
            }
            Tok::Kw("FN") => {
                self.advance();
                let name = self.expect_ident()?;
                self.expect_punct("(")?;
                let mut params = Vec::new();
                if !self.check_punct(")") {
                    loop {
                        let pname = self.expect_ident()?;
                        let mut pty = None;
                        if self.eat_punct(":") {
                            pty = Some(self.expect_ident()?);
                        }
                        params.push((pname, pty));
                        if !self.eat_punct(",") {
                            break;
                        }
                    }
                }
                self.expect_punct(")")?;
                let mut ret = None;
                // both `: Type` and `-> Type` are accepted for a return annotation
                let arrow = self.check_punct("-") && matches!(self.peek_at(1), Tok::Punct(">"));
                if arrow {
                    self.advance();
                    self.advance();
                    ret = Some(self.expect_ident()?);
                } else if self.eat_punct(":") {
                    ret = Some(self.expect_ident()?);
                }
                let body = self.parse_block()?;
                self.expect_kw("END")?;
                Ok(Stmt::Fn { name, params, ret, body, annotations: Vec::new(), line })
            }
            Tok::Kw("RETURN") => {
                self.advance();
                if self.check_kw("END") || self.check_kw("ELSE") || matches!(self.peek(), Tok::Eof) {
                    Ok(Stmt::Return(None, line))
                } else {
                    let e = self.parse_expr()?;
                    self.eat_punct(";");
                    Ok(Stmt::Return(Some(e), line))
                }
            }
            Tok::Kw("PRINT") => {
                self.advance();
                let e = self.parse_expr()?;
                self.eat_punct(";");
                Ok(Stmt::Print(e, line))
            }
            Tok::Kw("ASSERT") => {
                self.advance();
                let e = self.parse_expr()?;
                self.eat_punct(";");
                Ok(Stmt::Assert(e, line))
            }
            Tok::Kw("BREAK") => {
                self.advance();
                Ok(Stmt::Break(line))
            }
            Tok::Kw("BUDGET") => {
                // budget "chain" amount: the amount is a whole number in the
                // chain's smallest unit, written as a number or as a string of
                // digits (a wei amount can be larger than a 64-bit integer)
                self.advance();
                let chain = self.expect_string()?;
                let amount = match self.peek().clone() {
                    Tok::Int(v) => {
                        self.advance();
                        v.to_string()
                    }
                    Tok::Str(v) => {
                        self.advance();
                        v
                    }
                    other => {
                        return Err(Diagnostic::new(
                            "UOL-SPEND-002",
                            format!("a budget is a whole number of the chain's smallest unit, got {}", describe(&other)),
                            self.line(),
                            self.col(),
                        )
                        .with_hint("write: budget \"eth-devnet\" 10000000000000000"))
                    }
                };
                self.eat_punct(";");
                Ok(Stmt::Budget { chain, amount, line })
            }
            Tok::Kw("CONTINUE") => {
                self.advance();
                Ok(Stmt::Continue(line))
            }
            Tok::Kw("ENTROPY") => {
                self.advance();
                let kind = self.expect_ident()?;
                let mut arg = None;
                if self.eat_punct("(") {
                    if !self.check_punct(")") {
                        arg = Some(self.expect_string()?);
                    }
                    self.expect_punct(")")?;
                }
                self.eat_punct(";");
                Ok(Stmt::Entropy { kind, arg, test_only: false, line })
            }
            Tok::Kw("MODE") => {
                self.advance();
                let name = self.expect_ident()?;
                self.eat_punct(";");
                Ok(Stmt::Mode(name, line))
            }
            Tok::Kw("AGENT") => {
                self.advance();
                let name = crate::stdlib::canonical_agent(&self.agent_name()?);
                self.expect_punct("(")?;
                let mut params = Vec::new();
                if !self.check_punct(")") {
                    loop {
                        let pname = self.expect_ident()?;
                        let mut pty = None;
                        if self.eat_punct(":") {
                            // `node` is a keyword, and the type an agent is given a node by
                            pty = Some(if self.check_kw("NODE") {
                                self.advance();
                                "node".to_string()
                            } else {
                                self.expect_ident()?
                            });
                        }
                        params.push((pname, pty));
                        if !self.eat_punct(",") {
                            break;
                        }
                    }
                }
                self.expect_punct(")")?;
                let mut agent_mode = None;
                if self.check_kw("MODE") {
                    self.advance();
                    agent_mode = Some(self.expect_ident()?);
                }
                let mut budget = None;
                if self.check_kw("BUDGET") {
                    self.advance();
                    match self.peek().clone() {
                        Tok::Int(v) if v > 0 => {
                            self.advance();
                            budget = Some(v as usize);
                        }
                        other => {
                            return Err(Diagnostic::new(
                                "UOL-PARSE-012",
                                format!("expected a positive step budget, found {}", describe(&other)),
                                line,
                                self.col(),
                            ))
                        }
                    }
                }
                let body = self.parse_block()?;
                self.expect_kw("END")?;
                Ok(Stmt::Agent { name, params, mode: agent_mode, budget, body, line })
            }
            Tok::Kw("TRY") => {
                self.advance();
                let body = self.parse_block()?;
                self.expect_kw("CATCH")?;
                let var = self.expect_ident()?;
                let handler = self.parse_block()?;
                self.expect_kw("END")?;
                Ok(Stmt::Try { body, var, handler, line })
            }
            Tok::Kw("SECURE") => {
                self.advance();
                self.expect_punct("{")?;
                let body = self.parse_block()?;
                self.expect_punct("}")?;
                Ok(Stmt::Secure(body, line))
            }
            Tok::Kw("MODEL") => {
                // model name = local("http://127.0.0.1:11434")
                self.advance();
                let name = self.expect_ident()?;
                self.expect_punct("=")?;
                match self.peek().clone() {
                    Tok::Ident(_) => {
                        self.advance();
                    }
                    other => {
                        return Err(Diagnostic::new(
                            "UOL-PARSE-005",
                            format!("expected local(...) after model {}, found {}", name, describe(&other)),
                            line,
                            self.col(),
                        ))
                    }
                }
                self.expect_punct("(")?;
                let url = self.expect_string()?;
                self.expect_punct(")")?;
                self.eat_punct(";");
                Ok(Stmt::Model { name, url, line })
            }
            Tok::Kw("NODE") => {
                self.advance();
                let name = self.expect_ident()?;
                self.expect_punct("=")?;
                // rpc("url") [chain "x"] [fallback ["a","b"]]
                match self.peek().clone() {
                    Tok::Kw("RPC") | Tok::Ident(_) => {
                        self.advance();
                    }
                    other => {
                        return Err(Diagnostic::new(
                            "UOL-PARSE-005",
                            format!("expected rpc(...) after node {}, found {}", name, describe(&other)),
                            line,
                            self.col(),
                        ))
                    }
                }
                self.expect_punct("(")?;
                let url = self.expect_string()?;
                self.expect_punct(")")?;
                let mut chain = String::new();
                let mut network = String::new();
                let mut fallback = Vec::new();
                let mut allow: Option<Vec<String>> = None;
                loop {
                    if self.check_kw("NETWORK") {
                        self.advance();
                        network = self.expect_string()?;
                        continue;
                    }
                    if self.check_kw("CHAIN") {
                        self.advance();
                        chain = self.expect_string()?;
                        continue;
                    }
                    if self.check_kw("ALLOW") {
                        self.advance();
                        let mut methods: Vec<String> = Vec::new();
                        if self.check_punct("*") {
                            self.advance();
                            methods.push("*".to_string());
                        } else {
                            loop {
                                methods.push(self.expect_string()?);
                                if !self.eat_punct(",") {
                                    break;
                                }
                            }
                        }
                        allow = Some(methods);
                        continue;
                    }
                    if self.check_kw("FALLBACK") {
                        self.advance();
                        self.expect_punct("[")?;
                        while !self.check_punct("]") {
                            fallback.push(self.expect_string()?);
                            if !self.eat_punct(",") {
                                break;
                            }
                        }
                        self.expect_punct("]")?;
                        continue;
                    }
                    break;
                }
                self.eat_punct(";");
                Ok(Stmt::Node(NodeDecl { name, chain, network, urls: vec![url], fallback, allow, line }))
            }
            Tok::Ident(name) => {
                // assignment or expression statement
                if matches!(self.peek_at(1), Tok::Punct("=")) {
                    self.advance();
                    self.advance();
                    let value = self.parse_expr()?;
                    self.eat_punct(";");
                    Ok(Stmt::Assign { name, value, line })
                } else {
                    let e = self.parse_expr()?;
                    self.eat_punct(";");
                    Ok(Stmt::ExprStmt(e, line))
                }
            }
            other => Err(Diagnostic::new(
                "UOL-PARSE-006",
                format!("unexpected {} at start of statement", describe(&other)),
                line,
                self.col(),
            )),
        }
    }

    pub fn parse_expr(&mut self) -> Result<Expr> {
        self.enter()?;
        let expr = self.parse_or();
        self.leave(1);
        expr
    }

    fn parse_or(&mut self) -> Result<Expr> {
        let mut left = self.parse_and()?;
        let mut built = 0;
        while self.eat_kw("OR") {
            let right = self.parse_and()?;
            self.enter()?;
            built += 1;
            left = Expr::Binary(BinOp::Or, Box::new(left), Box::new(right));
        }
        self.leave(built);
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr> {
        let mut left = self.parse_equality()?;
        let mut built = 0;
        while self.eat_kw("AND") {
            let right = self.parse_equality()?;
            self.enter()?;
            built += 1;
            left = Expr::Binary(BinOp::And, Box::new(left), Box::new(right));
        }
        self.leave(built);
        Ok(left)
    }

    fn parse_equality(&mut self) -> Result<Expr> {
        let mut left = self.parse_comparison()?;
        let mut built = 0;
        loop {
            let op = if self.eat_punct("==") {
                Some(BinOp::Eq)
            } else if self.eat_punct("!=") {
                Some(BinOp::Ne)
            } else {
                None
            };
            match op {
                Some(op) => {
                    let right = self.parse_comparison()?;
                    self.enter()?;
                    built += 1;
                    left = Expr::Binary(op, Box::new(left), Box::new(right));
                }
                None => break,
            }
        }
        self.leave(built);
        Ok(left)
    }

    fn parse_comparison(&mut self) -> Result<Expr> {
        let mut left = self.parse_additive()?;
        let mut built = 0;
        loop {
            let op = if self.eat_punct("<=") {
                Some(BinOp::Le)
            } else if self.eat_punct(">=") {
                Some(BinOp::Ge)
            } else if self.eat_punct("<") {
                Some(BinOp::Lt)
            } else if self.eat_punct(">") {
                Some(BinOp::Gt)
            } else {
                None
            };
            match op {
                Some(op) => {
                    let right = self.parse_additive()?;
                    self.enter()?;
                    built += 1;
                    left = Expr::Binary(op, Box::new(left), Box::new(right));
                }
                None => break,
            }
        }
        self.leave(built);
        Ok(left)
    }

    fn parse_additive(&mut self) -> Result<Expr> {
        let mut left = self.parse_multiplicative()?;
        let mut built = 0;
        loop {
            let op = if self.eat_punct("+") {
                Some(BinOp::Add)
            } else if self.eat_punct("-") {
                Some(BinOp::Sub)
            } else {
                None
            };
            match op {
                Some(op) => {
                    let right = self.parse_multiplicative()?;
                    self.enter()?;
                    built += 1;
                    left = Expr::Binary(op, Box::new(left), Box::new(right));
                }
                None => break,
            }
        }
        self.leave(built);
        Ok(left)
    }

    fn parse_multiplicative(&mut self) -> Result<Expr> {
        let mut left = self.parse_unary()?;
        let mut built = 0;
        loop {
            let op = if self.eat_punct("*") {
                Some(BinOp::Mul)
            } else if self.eat_punct("/") {
                Some(BinOp::Div)
            } else if self.eat_punct("%") {
                Some(BinOp::Mod)
            } else {
                None
            };
            match op {
                Some(op) => {
                    let right = self.parse_unary()?;
                    self.enter()?;
                    built += 1;
                    left = Expr::Binary(op, Box::new(left), Box::new(right));
                }
                None => break,
            }
        }
        self.leave(built);
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr> {
        if self.eat_punct("-") {
            self.enter()?;
            let inner = self.parse_unary();
            self.leave(1);
            return Ok(Expr::Unary(UnOp::Neg, Box::new(inner?)));
        }
        if self.eat_kw("NOT") {
            self.enter()?;
            let inner = self.parse_unary();
            self.leave(1);
            return Ok(Expr::Unary(UnOp::Not, Box::new(inner?)));
        }
        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> Result<Expr> {
        let mut base = self.parse_primary()?;
        let mut built = 0;
        loop {
            if self.check_punct("(") {
                self.advance();
                let mut args = Vec::new();
                if !self.check_punct(")") {
                    loop {
                        args.push(self.parse_expr()?);
                        if !self.eat_punct(",") {
                            break;
                        }
                    }
                }
                self.expect_punct(")")?;
                let callee = match &base {
                    Expr::Var(name) => match canonical_builtin(name) {
                        Some(b) => Callee::Builtin(b),
                        None => Callee::Fn(name.clone()),
                    },
                    other => {
                        return Err(Diagnostic::new(
                            "UOL-PARSE-007",
                            format!("call target must be a plain name, got {}", kind_of(other)),
                            self.line(),
                            self.col(),
                        )
                        .with_hint("Phase 1 does not support calling a value returned by an expression"))
                    }
                };
                base = Expr::Call(callee, args);
                continue;
            }
            if self.check_punct("[") {
                self.advance();
                let idx = self.parse_expr()?;
                self.expect_punct("]")?;
                self.enter()?;
                built += 1;
                base = Expr::Index(Box::new(base), Box::new(idx));
                continue;
            }
            if self.check_punct(".") {
                self.advance();
                let name = self.expect_ident()?;
                self.enter()?;
                built += 1;
                base = Expr::Field(Box::new(base), name);
                continue;
            }
            break;
        }
        self.leave(built);
        Ok(base)
    }

    fn parse_primary(&mut self) -> Result<Expr> {
        match self.peek().clone() {
            Tok::Int(v) => {
                self.advance();
                Ok(Expr::Int(v))
            }
            Tok::Float(v) => {
                self.advance();
                Ok(Expr::Float(v))
            }
            Tok::Str(s) => {
                self.advance();
                Ok(Expr::Str(s))
            }
            Tok::Kw("TRUE") => {
                self.advance();
                Ok(Expr::Bool(true))
            }
            Tok::Kw("FALSE") => {
                self.advance();
                Ok(Expr::Bool(false))
            }
            Tok::Kw("SPAWN") => {
                self.advance();
                let name = self.agent_name()?;
                self.expect_punct("(")?;
                let mut args = Vec::new();
                if !self.check_punct(")") {
                    loop {
                        args.push(self.parse_expr()?);
                        if !self.eat_punct(",") {
                            break;
                        }
                    }
                }
                self.expect_punct(")")?;
                Ok(Expr::Spawn { name: crate::stdlib::canonical_agent(&name), args, line: self.line() })
            }
            Tok::Ident(name) => {
                self.advance();
                Ok(Expr::Var(name))
            }
            Tok::Punct("(") => {
                self.advance();
                let e = self.parse_expr()?;
                self.expect_punct(")")?;
                Ok(e)
            }
            Tok::Punct("[") => {
                self.advance();
                let mut items = Vec::new();
                if !self.check_punct("]") {
                    loop {
                        items.push(self.parse_expr()?);
                        if !self.eat_punct(",") {
                            break;
                        }
                    }
                }
                self.expect_punct("]")?;
                Ok(Expr::List(items))
            }
            Tok::Punct("{") => {
                self.advance();
                let mut entries = Vec::new();
                if !self.check_punct("}") {
                    loop {
                        let key = match self.peek().clone() {
                            Tok::Str(s) => {
                                self.advance();
                                s
                            }
                            Tok::Ident(s) => {
                                self.advance();
                                s
                            }
                            other => {
                                return Err(Diagnostic::new(
                                    "UOL-PARSE-008",
                                    format!("map key must be a name or string, found {}", describe(&other)),
                                    self.line(),
                                    self.col(),
                                ))
                            }
                        };
                        self.expect_punct(":")?;
                        let value = self.parse_expr()?;
                        entries.push((key, value));
                        if !self.eat_punct(",") {
                            break;
                        }
                    }
                }
                self.expect_punct("}")?;
                Ok(Expr::Map(entries))
            }
            other => Err(Diagnostic::new(
                "UOL-PARSE-009",
                format!("expected an expression, found {}", describe(&other)),
                self.line(),
                self.col(),
            )),
        }
    }
}

fn describe(tok: &Tok) -> String {
    match tok {
        Tok::Ident(s) => format!("name {:?}", s),
        Tok::Int(v) => format!("integer {}", v),
        Tok::Float(v) => format!("number {}", v),
        Tok::Str(s) => format!("string {:?}", s),
        Tok::Punct(p) => format!("{:?}", p),
        Tok::Kw(k) => format!("keyword {}", k),
        Tok::Eof => "end of file".to_string(),
    }
}

fn kind_of(e: &Expr) -> &'static str {
    match e {
        Expr::Call(..) => "a call",
        Expr::Field(..) => "a field access",
        Expr::Index(..) => "an index",
        _ => "an expression",
    }
}
