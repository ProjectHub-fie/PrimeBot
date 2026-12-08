/**
 * Small accessors that work with both a GuildMember and a User, so the
 * commands never care which one target resolution returned.
 */

function asUser(entity) {
    if (!entity) return null;
    return entity.user || entity;
}

function idOf(entity) {
    const user = asUser(entity);
    return user?.id || null;
}

function displayName(entity) {
    const user = asUser(entity);
    if (!user) return 'Unknown';
    if (typeof entity?.displayName === 'string' && entity.displayName.trim()) return entity.displayName;
    return user.globalName || user.displayName || user.username || user.tag || user.id || 'Unknown';
}

function usernameOf(entity) {
    const user = asUser(entity);
    return user?.username || user?.tag || user?.id || 'Unknown';
}

function avatarUrl(entity, size = 128) {
    const user = asUser(entity);
    if (!user || typeof user.displayAvatarURL !== 'function') return null;
    try {
        return user.displayAvatarURL({ extension: 'png', size });
    } catch (_) {
        return null;
    }
}

function isBot(entity) {
    const user = asUser(entity);
    return user?.bot === true;
}

function mention(entity) {
    const id = idOf(entity);
    return id ? `<@${id}>` : displayName(entity);
}

module.exports = {
    asUser,
    idOf,
    displayName,
    usernameOf,
    avatarUrl,
    isBot,
    mention,
};
