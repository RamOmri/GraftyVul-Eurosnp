'use strict';

const fs = require('fs');
const path = require('path');

class JsonStore {
    constructor(file, initial) {
        this.file = file;
        let state = null;
        try {
            state = JSON.parse(fs.readFileSync(file, 'utf8'));
        } catch (_) {
            state = null;
        }
        this.state = (state && typeof state === 'object' && !Array.isArray(state)) ? state : initial;
    }

    save() {
        fs.mkdirSync(path.dirname(this.file), { recursive: true });
        const tmp = `${this.file}.tmp`;
        fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2));
        fs.renameSync(tmp, this.file);
    }
}

module.exports = { JsonStore };
