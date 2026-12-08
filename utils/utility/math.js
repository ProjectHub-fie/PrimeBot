/**
 * Safe arithmetic evaluator for `$calculate`.
 *
 * This is a hand-written recursive-descent parser — there is no `eval`, no
 * `Function` constructor and no access to any JavaScript scope. Supported:
 *   numbers, + - * / % ^, parentheses, unary +/-,
 *   functions: sqrt, abs, round, floor, ceil, log, ln,
 *   constants: pi, e
 *
 * Any other identifier, malformed expression or non-finite result is rejected
 * with a short user-facing error.
 */

const { LIMITS } = require('./constants');

const FUNCTIONS = Object.freeze({
    sqrt: Math.sqrt,
    abs: Math.abs,
    round: Math.round,
    floor: Math.floor,
    ceil: Math.ceil,
    log: Math.log10,
    ln: Math.log,
});

const CONSTANTS = Object.freeze({ pi: Math.PI, e: Math.E });

const MAX_POWER = 1e4;
const MAX_DEPTH = 24;

class MathError extends Error {}

function tokenize(source) {
    const tokens = [];
    let index = 0;
    while (index < source.length) {
        const char = source[index];
        if (/\s/.test(char)) { index += 1; continue; }
        if (/[0-9.]/.test(char)) {
            let end = index;
            let dots = 0;
            while (end < source.length && /[0-9.]/.test(source[end])) {
                if (source[end] === '.') dots += 1;
                end += 1;
            }
            const raw = source.slice(index, end);
            if (dots > 1 || raw === '.') throw new MathError('Malformed number.');
            tokens.push({ type: 'number', value: Number(raw) });
            index = end;
            continue;
        }
        if (/[a-zA-Z]/.test(char)) {
            let end = index;
            while (end < source.length && /[a-zA-Z]/.test(source[end])) end += 1;
            tokens.push({ type: 'word', value: source.slice(index, end).toLowerCase() });
            index = end;
            continue;
        }
        if ('+-*/%^()'.includes(char)) {
            tokens.push({ type: 'op', value: char });
            index += 1;
            continue;
        }
        if (char === '×' || char === 'x' || char === 'X') { tokens.push({ type: 'op', value: '*' }); index += 1; continue; }
        if (char === '÷') { tokens.push({ type: 'op', value: '/' }); index += 1; continue; }
        if (char === ',') { tokens.push({ type: 'op', value: ',' }); index += 1; continue; }
        throw new MathError(`Unexpected character \`${char}\`.`);
    }
    return tokens;
}

function evaluate(source) {
    const expression = String(source ?? '').trim();
    if (!expression) return { ok: false, error: 'Give me an expression to evaluate.' };
    if (expression.length > LIMITS.expressionLength) {
        return { ok: false, error: `That expression is too long (max ${LIMITS.expressionLength} characters).` };
    }

    let tokens;
    try {
        tokens = tokenize(expression);
    } catch (err) {
        return { ok: false, error: err.message };
    }
    if (!tokens.length) return { ok: false, error: 'Give me an expression to evaluate.' };

    let position = 0;
    let depth = 0;

    const peek = () => tokens[position];
    const next = () => tokens[position++];
    const isOp = (value) => {
        const token = peek();
        return token && token.type === 'op' && token.value === value;
    };

    function parseExpression() {
        let value = parseTerm();
        while (peek() && peek().type === 'op' && (peek().value === '+' || peek().value === '-')) {
            const op = next().value;
            const right = parseTerm();
            value = op === '+' ? value + right : value - right;
        }
        return value;
    }

    function parseTerm() {
        let value = parseUnary();
        while (peek() && peek().type === 'op' && ['*', '/', '%'].includes(peek().value)) {
            const op = next().value;
            const right = parseUnary();
            if ((op === '/' || op === '%') && right === 0) throw new MathError('Cannot divide by zero.');
            if (op === '*') value *= right;
            else if (op === '/') value /= right;
            else value %= right;
        }
        return value;
    }

    function parseUnary() {
        if (isOp('-')) { next(); return -parseUnary(); }
        if (isOp('+')) { next(); return parseUnary(); }
        return parsePower();
    }

    function parsePower() {
        const base = parsePrimary();
        if (isOp('^')) {
            next();
            const exponent = parseUnary();
            if (Math.abs(exponent) > MAX_POWER) throw new MathError('That exponent is too large.');
            return base ** exponent;
        }
        return base;
    }

    function parsePrimary() {
        depth += 1;
        if (depth > MAX_DEPTH) throw new MathError('That expression is nested too deeply.');

        const token = next();
        if (!token) throw new MathError('The expression ends unexpectedly.');

        if (token.type === 'number') { depth -= 1; return token.value; }

        if (token.type === 'word') {
            if (Object.prototype.hasOwnProperty.call(CONSTANTS, token.value)) {
                depth -= 1;
                return CONSTANTS[token.value];
            }
            if (Object.prototype.hasOwnProperty.call(FUNCTIONS, token.value)) {
                if (!isOp('(')) throw new MathError(`\`${token.value}\` needs parentheses.`);
                next();
                const arg = parseExpression();
                if (!isOp(')')) throw new MathError('Missing a closing parenthesis.');
                next();
                const result = FUNCTIONS[token.value](arg);
                depth -= 1;
                if (!Number.isFinite(result)) throw new MathError('That function returned an invalid result.');
                return result;
            }
            throw new MathError(`I do not know \`${token.value}\`.`);
        }

        if (token.type === 'op' && token.value === '(') {
            const value = parseExpression();
            if (!isOp(')')) throw new MathError('Missing a closing parenthesis.');
            next();
            depth -= 1;
            return value;
        }

        throw new MathError(`Unexpected \`${token.value}\`.`);
    }

    try {
        const value = parseExpression();
        if (position < tokens.length) throw new MathError('Unexpected trailing input.');
        if (!Number.isFinite(value)) throw new MathError('The result is not a finite number.');
        return { ok: true, value };
    } catch (err) {
        if (err instanceof MathError) return { ok: false, error: err.message };
        return { ok: false, error: 'I could not evaluate that expression.' };
    }
}

/** 1234567.891 → `1,234,567.891` (max 6 decimals, no exponent notation). */
function formatNumber(value) {
    if (!Number.isFinite(value)) return '—';
    const rounded = Math.abs(value) >= 1e15
        ? value.toExponential(6)
        : String(Number(value.toFixed(6)));
    const [whole, decimals] = rounded.split('.');
    const grouped = whole.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
    return decimals ? `${grouped}.${decimals}` : grouped;
}

module.exports = {
    evaluate,
    formatNumber,
    MathError,
    FUNCTIONS,
    CONSTANTS,
};
