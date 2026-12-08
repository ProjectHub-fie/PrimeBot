class SnipeManager {
    constructor() {
        this.lastDeleted = new Map();
        this.lastEdited = new Map();
        // Bounded so a busy bot cannot grow these maps forever.
        this.maxEntries = 1000;
    }

    getKey(guildId, channelId) {
        return `${guildId}:${channelId}`;
    }

    _trim(map) {
        while (map.size > this.maxEntries) {
            const oldest = map.keys().next().value;
            if (oldest === undefined) break;
            map.delete(oldest);
        }
    }

    store(message) {
        if (!message || !message.guildId || !message.channelId) return;
        if (message.author?.bot) return;

        const key = this.getKey(message.guildId, message.channelId);
        const snapshot = {
            content: message.content || null,
            authorId: message.author?.id || null,
            authorUsername: message.author?.tag || message.author?.username || null,
            createdTimestamp: message.createdTimestamp || Date.now(),
            attachments: message.attachments?.map(att => ({
                url: att.url,
                name: att.name,
                contentType: att.contentType,
            })) || [],
            embeds: message.embeds?.length || 0,
            pinned: Boolean(message.pinned),
        };

        this.lastDeleted.set(key, snapshot);
        this._trim(this.lastDeleted);
    }

    get(guildId, channelId) {
        if (!guildId || !channelId) return null;
        return this.lastDeleted.get(this.getKey(guildId, channelId)) || null;
    }

    /**
     * Snapshot an edit for `$editsnipe`. `oldMessage.content` is null when the
     * pre-edit message was not cached, which is recorded as unknown instead of
     * being invented.
     */
    storeEdit(oldMessage, newMessage) {
        if (!newMessage || !newMessage.guildId || !newMessage.channelId) return;
        if (newMessage.author?.bot) return;

        const before = typeof oldMessage?.content === 'string' ? oldMessage.content : null;
        const after = typeof newMessage.content === 'string' ? newMessage.content : null;
        if (before !== null && before === after) return;

        const key = this.getKey(newMessage.guildId, newMessage.channelId);
        this.lastEdited.set(key, {
            before,
            after,
            authorId: newMessage.author?.id || null,
            authorUsername: newMessage.author?.tag || newMessage.author?.username || null,
            editedAt: Date.now(),
            url: newMessage.url || null,
        });
        this._trim(this.lastEdited);
    }

    getEdit(guildId, channelId) {
        if (!guildId || !channelId) return null;
        return this.lastEdited.get(this.getKey(guildId, channelId)) || null;
    }
}

module.exports = SnipeManager;
