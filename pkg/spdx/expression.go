package spdx

import (
	"fmt"
	"strings"
)

// TokenType represents a lexical token in an SPDX license expression.
type TokenType int

const (
	TokenIdent TokenType = iota
	TokenOr
	TokenAnd
	TokenWith
	TokenLParen
	TokenRParen
)

type Token struct {
	Type  TokenType
	Value string
}

// TokenizeExpression converts an expression string into tokens.
func TokenizeExpression(expr string) []Token {
	// Support Cargo-style "MIT / Apache-2.0" as OR
	expr = strings.ReplaceAll(expr, " / ", " OR ")
	expr = strings.ReplaceAll(expr, "/", " OR ")

	var tokens []Token
	runes := []rune(expr)
	n := len(runes)
	i := 0

	for i < n {
		r := runes[i]
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			i++
			continue
		}
		if r == '(' {
			tokens = append(tokens, Token{Type: TokenLParen, Value: "("})
			i++
			continue
		}
		if r == ')' {
			tokens = append(tokens, Token{Type: TokenRParen, Value: ")"})
			i++
			continue
		}

		// Read identifier or keyword
		start := i
		for i < n && runes[i] != '(' && runes[i] != ')' && runes[i] != ' ' && runes[i] != '\t' {
			i++
		}
		word := string(runes[start:i])
		upper := strings.ToUpper(word)

		switch upper {
		case "OR":
			tokens = append(tokens, Token{Type: TokenOr, Value: "OR"})
		case "AND":
			tokens = append(tokens, Token{Type: TokenAnd, Value: "AND"})
		case "WITH":
			tokens = append(tokens, Token{Type: TokenWith, Value: "WITH"})
		default:
			tokens = append(tokens, Token{Type: TokenIdent, Value: word})
		}
	}

	return tokens
}

// NormalizeExpression takes a compound expression and normalizes all constituent license IDs.
func NormalizeExpression(raw string) string {
	tokens := TokenizeExpression(raw)
	if len(tokens) == 0 {
		return "UNKNOWN"
	}

	var sb strings.Builder
	for i, tok := range tokens {
		if i > 0 && tok.Type != TokenRParen && tokens[i-1].Type != TokenLParen {
			sb.WriteString(" ")
		}
		switch tok.Type {
		case TokenIdent:
			sb.WriteString(NormalizeSingleLicense(tok.Value))
		case TokenOr:
			sb.WriteString("OR")
		case TokenAnd:
			sb.WriteString("AND")
		case TokenWith:
			sb.WriteString("WITH")
		case TokenLParen:
			sb.WriteString("(")
		case TokenRParen:
			sb.WriteString(")")
		}
	}
	return sb.String()
}

// NormalizeSingleLicense normalizes a single license identifier.
func NormalizeSingleLicense(token string) string {
	token = strings.TrimSpace(token)
	if _, exists := BuiltInLicenses[token]; exists {
		return token
	}
	clean := cleanToken(token)
	if id, exists := aliasMap[clean]; exists {
		return id
	}
	return token
}

// RiskRank returns a numerical order for comparison (lower is less restrictive).
func RiskRank(tier RiskTier) int {
	switch tier {
	case RiskPermissive:
		return 1
	case RiskWeakCopyleft:
		return 2
	case RiskStrongCopyleft:
		return 3
	case RiskNetworkViralCopyleft:
		return 4
	default:
		return 5 // RiskUnknown
	}
}

// MinRisk returns the less restrictive risk tier (used for OR disjunctions).
func MinRisk(a, b RiskTier) RiskTier {
	if RiskRank(a) <= RiskRank(b) {
		return a
	}
	return b
}

// MaxRisk returns the more restrictive risk tier (used for AND conjunctions).
func MaxRisk(a, b RiskTier) RiskTier {
	if RiskRank(a) >= RiskRank(b) {
		return a
	}
	return b
}

// EvaluateExpressionRisk computes the effective legal risk tier for a compound expression.
func EvaluateExpressionRisk(raw string) RiskTier {
	tokens := TokenizeExpression(raw)
	if len(tokens) == 0 {
		return RiskUnknown
	}

	parser := &exprParser{tokens: tokens, pos: 0}
	risk, err := parser.parseOr()
	if err != nil {
		// Fallback: evaluate all individual identifiers
		return fallbackEvaluateRisk(tokens)
	}
	return risk
}

type exprParser struct {
	tokens []Token
	pos    int
}

func (p *exprParser) peek() *Token {
	if p.pos < len(p.tokens) {
		return &p.tokens[p.pos]
	}
	return nil
}

func (p *exprParser) next() *Token {
	tok := p.peek()
	if tok != nil {
		p.pos++
	}
	return tok
}

func (p *exprParser) parseOr() (RiskTier, error) {
	left, err := p.parseAnd()
	if err != nil {
		return RiskUnknown, err
	}

	for {
		tok := p.peek()
		if tok != nil && tok.Type == TokenOr {
			p.next() // consume OR
			right, err := p.parseAnd()
			if err != nil {
				return left, err
			}
			// In an OR, developer can choose the least restrictive license
			left = MinRisk(left, right)
		} else {
			break
		}
	}
	return left, nil
}

func (p *exprParser) parseAnd() (RiskTier, error) {
	left, err := p.parsePrimary()
	if err != nil {
		return RiskUnknown, err
	}

	for {
		tok := p.peek()
		if tok != nil && tok.Type == TokenAnd {
			p.next() // consume AND
			right, err := p.parsePrimary()
			if err != nil {
				return left, err
			}
			// In an AND, developer must comply with both (most restrictive)
			left = MaxRisk(left, right)
		} else {
			break
		}
	}
	return left, nil
}

func (p *exprParser) parsePrimary() (RiskTier, error) {
	tok := p.next()
	if tok == nil {
		return RiskUnknown, fmt.Errorf("unexpected end of expression")
	}

	if tok.Type == TokenLParen {
		risk, err := p.parseOr()
		if err != nil {
			return RiskUnknown, err
		}
		rParen := p.next()
		if rParen == nil || rParen.Type != TokenRParen {
			return risk, nil // lenient with missing closing paren
		}
		return risk, nil
	}

	if tok.Type == TokenIdent {
		// Handle optional WITH exception (e.g. Apache-2.0 WITH LLVM-exception)
		peek := p.peek()
		if peek != nil && peek.Type == TokenWith {
			p.next() // consume WITH
			p.next() // consume exception ident
		}

		id := NormalizeSingleLicense(tok.Value)
		if rec, exists := BuiltInLicenses[id]; exists {
			return rec.RiskTier, nil
		}
		return RiskUnknown, nil
	}

	return RiskUnknown, fmt.Errorf("unexpected token: %s", tok.Value)
}

func fallbackEvaluateRisk(tokens []Token) RiskTier {
	var currentRisk RiskTier = RiskUnknown
	hasOr := false
	hasAnd := false

	for _, t := range tokens {
		if t.Type == TokenOr {
			hasOr = true
		} else if t.Type == TokenAnd {
			hasAnd = true
		}
	}

	isFirst := true
	for _, t := range tokens {
		if t.Type == TokenIdent {
			id := NormalizeSingleLicense(t.Value)
			tier := RiskUnknown
			if rec, exists := BuiltInLicenses[id]; exists {
				tier = rec.RiskTier
			}
			if isFirst {
				currentRisk = tier
				isFirst = false
			} else if hasOr && !hasAnd {
				currentRisk = MinRisk(currentRisk, tier)
			} else {
				currentRisk = MaxRisk(currentRisk, tier)
			}
		}
	}
	return currentRisk
}
