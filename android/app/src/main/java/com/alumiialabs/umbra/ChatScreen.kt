package com.alumiialabs.umbra

import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import android.text.format.DateUtils
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.DisposableEffect
import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.border
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.animation.core.tween
import androidx.compose.animation.animateColorAsState
import kotlin.math.roundToInt
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.gestures.rememberDraggableState
import androidx.compose.foundation.gestures.draggable
import androidx.compose.foundation.gestures.Orientation
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animate
import androidx.compose.animation.shrinkVertically
import androidx.compose.animation.fadeOut
import androidx.compose.animation.fadeIn
import androidx.compose.animation.expandVertically
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.runtime.snapshotFlow
import androidx.compose.foundation.gestures.scrollBy
import java.nio.CharBuffer
import android.os.PersistableBundle
import android.content.Context
import android.content.ClipboardManager
import android.content.ClipData
import uniffi.umbra_ffi.FfiKeyChange
import uniffi.umbra_ffi.FfiModNote
import uniffi.umbra_ffi.FfiRole
import uniffi.umbra_ffi.FfiRosterNote
import uniffi.umbra_ffi.MsgReaction
import androidx.compose.ui.unit.sp
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.material3.minimumInteractiveComponentSize

@Composable
fun ChatScreen(chat: Chat, onBack: () -> Unit, push: (Screen) -> Unit, target: List<Byte>? = null) {
    var lines by remember { mutableStateOf(emptyList<Line>()) }
    val listState = rememberLazyListState()
    val conversation = chat.conversation
    val composer = rememberPlatformField()
    val state = remember(conversation) { ChatState(composer, unseenAtOpen = chat.unread) }

    BackHandler(enabled = state.threadOf != null) { state.threadOf = null }

    ChatListEffects(conversation, state, lines, listState) { loaded -> lines = loaded }

    // Part 6 §6.6.9: the text of the field starts and ends a typing state.
    LaunchedEffect(conversation) {
        composer.onChange = {
            state.textChanges++
            if (!chat.isGroup) Core.typing(conversation, !composer.isEmpty)
        }
    }

    val scope = rememberCoroutineScope()
    val jumpTo = { target: List<Byte> ->
        val at = lines.indexOfFirst { it.key == target }

        if (at >= 0) {
            scope.launch {
                // The first item of the list is the chip of the view.
                listState.animateScrollToItem(at + 1)
                state.flashed = target
                delay(900)
                state.flashed = null
            }
        }
    }

    ChatTargetJump(conversation, target, lines, listState, state)

    DisposableEffect(conversation) { onDispose { state.unsent.wipe() } }

    ChatStatusEffects(chat, state)

    val save = rememberSave()

    ChatRecordingGuard(conversation, state)
    ChatDraftEffects(conversation, state)
    val onRecord = rememberVoiceStart(state)
    ChatNoticeEffects(state)

    ChatSheets(chat, state, save)

    Column(Modifier.fillMaxSize()) {
        ChatTopBar(chat, state, onBack, push)
        BlockedLine(chat)
        ChatBanners(chat, state.isQueueFull)

        MessageList(Modifier.weight(1f), chat, state, lines, listState, save, push, jumpTo)
        ChatNotices(chat, state)

        // An answer and an edit start with the keyboard open, as a user
        // expects it.
        LaunchedEffect(state.answered, state.edited) {
            if (state.answered != null || state.edited != null) composer.focus()
        }

        AttachSheet(chat, state, push)

        val stopped = stoppedNote(chat, state.ownRole)
        if (stopped != null) {
            Column(Modifier.fillMaxWidth().padding(horizontal = PressInset, vertical = 12.dp)) {
                Note(stopped, tag = TestTags.CHAT_STOPPED)
            }
            return@Column
        }

        // IDN-025: a key change blocks the conversation until the answer.
        state.keyChange?.let { pending ->
            KeyChangePanel(chat, pending) { push(Screen.Verify(conversation)) }
            return@Column
        }

        // NET-355: the question blocks nothing, and the composer stays.
        if (state.asksRenewal) RenewalPanel(chat)

        AudioEncodingRow(conversation)
        Composer(chat, state, onRecord)
    }
}

/**
 * The state that the parts of one conversation view share. One instance lives
 * for one conversation, thus each value starts again with a new conversation.
 */
private class ChatState(
    val composer: PlatformFieldState,
    // The count of the messages that the user did not see, at the moment the
    // view opened. The read marker moves at once, and the line stays where
    // it was for this visit.
    val unseenAtOpen: Int,
) {
    // WIR-273: the records of one thread show together, under their root.
    var threadOf by mutableStateOf<List<Byte>?>(null)

    var newFrom by mutableStateOf<ULong?>(null)
    var isPlaced by mutableStateOf(false)

    // Whether the list follows its end at the next load. A user at the end
    // stays there when a message comes or when the newest bubble grows, by a
    // reaction or an edit. A user who reads further up stays there. A send of
    // this user leads to the end. The mark stays until the list is at its end,
    // because a second load can stop the move of the first one.
    var followsEnd by mutableStateOf(false)
    var jumpsAtNextLoad by mutableStateOf(false)

    // The message under the finger, the message whose links show, the message
    // to forward, and the message that the composer answers.
    var chosen by mutableStateOf<Line?>(null)
    var linksOf by mutableStateOf<Line?>(null)
    var forwarding by mutableStateOf<Line?>(null)
    var answered by mutableStateOf<Line?>(null)

    // The message that a jump from an answer shows for a moment.
    var flashed by mutableStateOf<List<Byte>?>(null)

    // The message whose text the composer changes, and the text that the
    // composer held before the edit. That text comes back at the end of the
    // edit (Part 7 §7.5.3).
    var edited by mutableStateOf<Line?>(null)
    var heldDraft by mutableStateOf<CharArray?>(null)

    // The count of the changes of the field, thus the draft goes to the
    // store while the view stays open.
    var textChanges by mutableIntStateOf(0)

    // The text of each send and each edit that has no result yet. One that
    // fails puts its text back into an empty composer, thus the user loses
    // no text.
    val unsent = UnsentText()

    // The message that the user wants to delete.
    var deleting by mutableStateOf<Line?>(null)
    // DEV-127: each of the two deletions has a confirmation of its own.
    var deletingOwn by mutableStateOf<Line?>(null)
    var deletingAll by mutableStateOf<Line?>(null)

    // Part 11 §11.9.6: the role of this member, the epochs of the moderators,
    // a remove that waits for its second confirmation, and each hidden
    // message that the user opened.
    var ownRole by mutableStateOf<FfiRole?>(null)
    // The name of each member, for the bubbles of a group. A contact that
    // left keeps its name on its earlier messages.
    var activeNames by mutableStateOf(emptyMap<UShort, String>())
    var formerNames by mutableStateOf(emptyMap<UShort, String>())
    val memberNames get() = formerNames + activeNames
    // The index of this member: a roster note about it says "You".
    var ownIndex by mutableStateOf<UShort?>(null)
    var modNotes by mutableStateOf(emptyList<FfiModNote>())
    var rosterNotes by mutableStateOf(emptyList<FfiRosterNote>())
    var removing by mutableStateOf<Line?>(null)
    val revealed = mutableStateListOf<List<Byte>>()

    // Part 4 §4.5.1: a new key of the contact waits for the answer.
    var keyChange by mutableStateOf<FfiKeyChange?>(null)
    // IMP-082: the records to a full queue stay queued, and the chat says why.
    var isQueueFull by mutableStateOf(false)

    // Part 3 `NET-355`: a request for a new connection waits for the answer.
    var asksRenewal by mutableStateOf(false)

    // GRP-425: a group where this member is an observer takes no forward.
    var forwardGroups by mutableStateOf(emptySet<Conversation>())

    var notice by mutableStateOf<String?>(null)
    // The sheet of the plus: a photo, a video, or a file.
    var isAttaching by mutableStateOf(false)

    // A voice message under way. The view discards a recording when it closes.
    var recording by mutableStateOf<VoiceRecording?>(null)

    // GRP-425: each member rejects a post of an observer.
    fun isObserver(chat: Chat): Boolean = chat.isGroup && ownRole == FfiRole.OBSERVER

    // GRP-338: the device that owns the channels makes each moderation epoch.
    fun mayModerate(chat: Chat): Boolean =
        chat.isGroup && !chat.isClosed && (ownRole ?: FfiRole.MEMBER) >= FfiRole.MODERATOR && Core.ownsChannels

    // A text that the app puts into the field is no typing of the user.
    fun putText(chars: CharArray) {
        val typing = composer.onChange
        composer.onChange = null
        composer.set(chars)
        composer.onChange = typing
        textChanges++
    }

    fun putBackDraft() {
        heldDraft?.let { draft ->
            putText(draft)
            draft.fill('\u0000')
        }
        heldDraft = null
    }

    fun endEdit() {
        if (edited != null) {
            composer.clear()
            edited = null
            putBackDraft()
        }
    }
}

/** Loads the messages, and puts the list at its place after each load. */
@Composable
private fun ChatListEffects(
    conversation: Conversation,
    state: ChatState,
    lines: List<Line>,
    listState: LazyListState,
    onLoaded: (List<Line>) -> Unit,
) {
    LaunchedEffect(conversation, Core.revision) {
        Core.load(conversation) { loaded ->
            if (!state.isPlaced) {
                // The line sits above the oldest of the received messages
                // that the user did not see.
                state.newFrom = loaded.filter { !it.info.outgoing }
                    .takeLast(state.unseenAtOpen)
                    .firstOrNull()
                    ?.info?.storedAtMs
            } else {
                state.followsEnd = state.followsEnd || state.jumpsAtNextLoad || !listState.canScrollForward
                state.jumpsAtNextLoad = false
            }
            onLoaded(loaded)
        }

        // The user looks at the conversation, thus each message is seen. A
        // view behind another app shows nothing, and a read receipt from it
        // would tell the contact a read that did not occur.
        if (Core.isOnScreen()) Core.markRead(conversation)
    }

    LaunchedEffect(lines) {
        if (lines.isEmpty()) return@LaunchedEffect

        // The item before each message is the chip of the view, and an
        // offset above each height means the end of the list.
        val toEnd = suspend { listState.scrollToItem(lines.lastIndex + 1, END_OF_LIST) }

        if (!state.isPlaced) {
            state.isPlaced = true
            // A visit that starts with new messages starts at the line.
            val firstNew = lines.indexOfFirst { it.info.storedAtMs == state.newFrom && !it.info.outgoing }
            if (firstNew >= 0) {
                listState.scrollToItem(firstNew)
                return@LaunchedEffect
            }

            state.followsEnd = true
        }

        if (state.followsEnd) {
            toEnd()
            state.followsEnd = false
        }
    }

    // The keyboard takes the lower part of the list, over several frames.
    // The list moves by each height that it loses, thus the messages that
    // the user looked at stay above the keyboard, as in each messenger.
    LaunchedEffect(listState) {
        var before = listState.layoutInfo.viewportSize.height
        snapshotFlow { listState.layoutInfo.viewportSize.height }.collect { height ->
            val lost = before - height
            before = height
            if (lost > 0) listState.scrollBy(lost.toFloat())
        }
    }
}

// A result of a search opens the conversation at its message. The view
// puts itself at its end first, thus the jump waits for one frame.
@Composable
private fun ChatTargetJump(
    conversation: Conversation,
    target: List<Byte>?,
    lines: List<Line>,
    listState: LazyListState,
    state: ChatState,
) {
    var isAtTarget by remember(conversation, target) { mutableStateOf(false) }
    LaunchedEffect(target, lines.isNotEmpty()) {
        if (target == null || isAtTarget || lines.isEmpty()) return@LaunchedEffect

        val at = lines.indexOfFirst { it.key == target }
        if (at < 0) return@LaunchedEffect

        isAtTarget = true
        androidx.compose.runtime.withFrameNanos { }
        listState.scrollToItem(at + 1)
        state.flashed = target
        delay(1_500)
        state.flashed = null
    }
}

/** Reads each status of the conversation from the core, at each revision. */
@Composable
private fun ChatStatusEffects(chat: Chat, state: ChatState) {
    val conversation = chat.conversation

    LaunchedEffect(conversation, Core.revision, Core.chats.size) {
        if (!chat.isGroup) Core.queueFull(conversation) { state.isQueueFull = it }
    }
    LaunchedEffect(conversation, Core.revision) {
        if (!chat.isGroup) Core.keyChange(conversation) { state.keyChange = it }
    }

    LaunchedEffect(conversation, Core.revision) {
        if (!chat.isGroup) Core.renewalAsk(conversation) { state.asksRenewal = it }
    }

    LaunchedEffect(conversation, Core.revision) {
        if (chat.isGroup) {
            Core.groupMembers(conversation) { members ->
                state.ownRole = members.firstOrNull { it.isSelf }?.role
                state.ownIndex = members.firstOrNull { it.isSelf }?.index
                state.activeNames = members.associate { member ->
                    val title = member.contact?.let { contact ->
                        Core.chats.firstOrNull { it.conversation.id.contentEquals(contact) }?.title
                    }
                    member.index to (if (member.isSelf) YOU else title ?: UiText.get(R.string.common_member_number, member.index.toInt()))
                }
            }
            Core.formerMemberNames(conversation) { state.formerNames = it }
            Core.moderationNotes(conversation) { state.modNotes = it }
        }
        // NET-103: a pairwise conversation takes the note of a delivery gap.
        Core.rosterNotes(conversation) { state.rosterNotes = it }
    }

    LaunchedEffect(state.forwarding) {
        state.forwardGroups = emptySet()
        if (state.forwarding == null) return@LaunchedEffect

        val groups = Core.chats.filter { it.isGroup && it.isMember && !it.isClosed && it.conversation != conversation }
        for (group in groups) {
            Core.groupMembers(group.conversation) { members ->
                if (members.firstOrNull { it.isSelf }?.role != FfiRole.OBSERVER) {
                    state.forwardGroups = state.forwardGroups + group.conversation
                }
            }
        }
    }
}

/** Ends a recording that the view cannot continue. */
@Composable
private fun ChatRecordingGuard(conversation: Conversation, state: ChatState) {
    DisposableEffect(conversation) {
        onDispose {
            state.recording?.discard()
            VoicePlayer.stop()
        }
    }

    // A recording ends when the app leaves the screen, because the platform
    // gives it no sound in the background.
    val owner = LocalLifecycleOwner.current
    DisposableEffect(owner) {
        val watcher = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) state.recording?.end()
        }
        owner.lifecycle.addObserver(watcher)
        onDispose { owner.lifecycle.removeObserver(watcher) }
    }
}

// Part 7 §7.5.3: the draft comes back at the open, and it stays when
// the view closes or the app leaves the screen. An edit is no draft:
// the text before the edit is.
@Composable
private fun ChatDraftEffects(conversation: Conversation, state: ChatState) {
    val owner = LocalLifecycleOwner.current

    LaunchedEffect(conversation) {
        Core.readDraft(conversation) { chars ->
            state.putText(chars)
            chars.fill('\u0000')
        }
    }
    val keepDraft: () -> Unit = {
        val draft = if (state.edited == null) state.composer.copy() else state.heldDraft?.copyOf() ?: CharArray(0)
        Core.keepDraft(conversation, draft)
    }
    // The auto-lock closes the store before the view leaves, thus a draft
    // that waits for the end of the view is lost.
    LaunchedEffect(conversation) {
        snapshotFlow { state.textChanges }.collectLatest { changes ->
            if (changes == 0) return@collectLatest

            delay(DRAFT_WAIT_MS)
            keepDraft()
        }
    }
    DisposableEffect(owner, conversation) {
        val keeper = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) keepDraft()
        }
        owner.lifecycle.addObserver(keeper)
        onDispose {
            owner.lifecycle.removeObserver(keeper)
            keepDraft()
            state.heldDraft?.fill('\u0000')
            state.heldDraft = null
        }
    }
}

/** The start of a voice message. It asks for the microphone when necessary. */
@Composable
private fun rememberVoiceStart(state: ChatState): () -> Unit {
    val context = LocalContext.current

    val startRecording = {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val made = VoiceRecording(context)
            if (made.start()) state.recording = made else state.notice = UiText.get(R.string.chat_microphone_did_not_start)
        }
    }

    val askMicrophone = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { allowed ->
        if (allowed) startRecording() else state.notice = UiText.get(R.string.chat_no_microphone_access)
    }

    return {
        val permission = ContextCompat.checkSelfPermission(context, Manifest.permission.RECORD_AUDIO)
        if (permission == PackageManager.PERMISSION_GRANTED) {
            startRecording()
        } else {
            askMicrophone.launch(Manifest.permission.RECORD_AUDIO)
        }
    }
}

@Composable
private fun ChatNoticeEffects(state: ChatState) {
    // A send that did not start says why in this view.
    LaunchedEffect(Core.fault) {
        Core.fault?.let {
            state.notice = it
            Core.fault = null
        }
    }
    LaunchedEffect(state.notice) {
        if (state.notice != null) {
            delay(4_000)
            state.notice = null
        }
    }
}

/** Each sheet of the view, in the sequence of its layers. */
@Composable
private fun ChatSheets(chat: Chat, state: ChatState, save: (Line) -> Unit) {
    ForwardSheet(chat.conversation, state)
    LinksSheet(state)
    MessageSheet(chat, state, save)
    PendingSendSheet(chat.conversation)
    RemoveSheet(state)
    DeleteSheet(state)
    DeleteOwnSheet(state)
    DeleteAllSheet(chat, state)
}

@Composable
private fun ForwardSheet(conversation: Conversation, state: ChatState) {
    state.forwarding?.let { line ->
        val targets = Core.chats.filter {
            !it.conversation.id.contentEquals(conversation.id) && !it.isClosed && it.isMember &&
                (!it.isGroup || it.conversation in state.forwardGroups)
        }

        ActionSheet(
            stringResource(R.string.chat_forward_to),
            targets.map { target ->
                RowEntry(if (target.isGroup) "user-group" else "comment", target.title) {
                    Core.forward(line.handle, target.conversation) {
                        state.notice = UiText.get(R.string.chat_forwarded_to, target.title)
                    }
                }
            },
            // A sheet with a title and no row says why it is empty.
            note = if (targets.isEmpty()) stringResource(R.string.chat_no_forward_target) else null,
            onDismiss = { state.forwarding = null },
        )
    }
}

@Composable
private fun LinksSheet(state: ChatState) {
    val context = LocalContext.current

    state.linksOf?.let { line ->
        ActionSheet(
            stringResource(R.string.chat_links),
            Links.of(line.text).map { url ->
                RowEntry(if (url.startsWith("umbra:", ignoreCase = true)) "link" else "globe", url) {
                    Links.open(context, url)
                }
            },
            onDismiss = { state.linksOf = null },
        )
    }
}

/** The actions of the message under the finger. */
@Composable
private fun MessageSheet(chat: Chat, state: ChatState, save: (Line) -> Unit) {
    state.chosen?.let { line ->
        val entries = if (line.info.deleted) {
            // DEV-105: the user can clear a placeholder.
            listOf(
                RowEntry("trash-can", stringResource(R.string.common_remove), tag = TestTags.MESSAGE_DELETE) {
                    Core.deleteForMe(line.handle)
                },
            )
        } else if (line.info.moderation == MOD_HIDE && line.key !in state.revealed) {
            hiddenMessageEntries(line, chat, state)
        } else {
            openMessageEntries(line, chat, state, save)
        }

        ActionSheet(
            stringResource(R.string.common_message),
            entries,
            // A placeholder takes no reaction, and Part 11 gives a group no
            // reaction path.
            top = if (line.info.deleted || chat.isGroup) {
                null
            } else {
                {
                    QuickReactions(line.reactions) { emoji ->
                        Core.react(line.handle, emoji)
                        state.chosen = null
                    }
                }
            },
            onDismiss = { state.chosen = null },
        )
    }
}

// A hidden message that the user did not open gives no content.
@Composable
private fun hiddenMessageEntries(line: Line, chat: Chat, state: ChatState): List<RowEntry> = buildList {
    if (state.mayModerate(chat)) {
        add(RowEntry("eye", stringResource(R.string.chat_show_for_everyone)) { Core.moderate(line.handle, MOD_UNHIDE) })
        add(RowEntry("ban", stringResource(R.string.common_remove_for_everyone)) { state.removing = line })
    }
    add(RowEntry("trash-can", stringResource(R.string.common_delete), tag = TestTags.MESSAGE_DELETE) { state.deleting = line })
}

/** The actions of a message that shows its content. */
@Composable
private fun openMessageEntries(line: Line, chat: Chat, state: ChatState, save: (Line) -> Unit): List<RowEntry> {
    val context = LocalContext.current
    val isObserver = state.isObserver(chat)

    return buildList {
        // IMP-075: a failed text goes again at the action of the user.
        if (line.info.outgoing && line.info.delivery.toInt() == FAILED && line.info.file == null && !isObserver) {
            add(
                RowEntry("rotate", stringResource(R.string.chat_send_again), tag = TestTags.MESSAGE_SEND_AGAIN) {
                    Core.sendAgain(line.handle)
                },
            )
        }
        add(
            RowEntry("reply", stringResource(R.string.common_reply), tag = TestTags.MESSAGE_REPLY) {
                state.endEdit()
                state.answered = line
            },
        )
        // The core says whether the text can change: a text of this
        // device, inside 24 hours, below the limit of revisions.
        if (line.info.editable && !isObserver) {
            add(
                RowEntry("pen", stringResource(R.string.common_edit), tag = TestTags.MESSAGE_EDIT) {
                    state.answered = null
                    // A second edit keeps the draft of the first one.
                    if (state.edited == null) state.heldDraft = state.composer.copy().takeIf { it.isNotEmpty() }
                    state.edited = line
                    // IMP-017: the field copies the text, and zeros
                    // overwrite this copy.
                    val copy = line.text.copyOf()
                    state.putText(copy)
                    copy.fill('\u0000')
                },
            )
        }

        val file = line.info.file
        if (file == null) {
            add(
                RowEntry("copy", stringResource(R.string.chat_copy_text), tag = TestTags.MESSAGE_COPY) {
                    copyMessage(context, line.text)
                },
            )
            // WIR-177: a text goes to another chat as a forward.
            // DEV-322: the sender of the message can prohibit it.
            if (line.poll == null && !line.info.noForward) {
                add(
                    RowEntry("share-nodes", stringResource(R.string.chat_forward), tag = TestTags.MESSAGE_FORWARD) {
                        state.forwarding = line
                    },
                )
            }
        } else if (file.state.toInt() == FILE_READY || line.info.outgoing) {
            // IMP-045: the user saves one file.
            add(RowEntry("download", stringResource(R.string.chat_save_to_device)) { save(line) })
        }
        // ATT-054: the sender sends a file again as a new upload.
        if (file != null && line.info.outgoing && file.state.toInt() == FILE_READY && !isObserver) {
            add(RowEntry("rotate", stringResource(R.string.chat_send_again)) { Core.resendFile(line.handle) })
        }

        // GRP-085: a hide is the first act of a moderator, and a
        // remove asks again (GRP-086). A closed group takes no act
        // (GRP-434).
        if (state.mayModerate(chat)) {
            if (line.info.moderation == MOD_HIDE) {
                add(RowEntry("eye", stringResource(R.string.chat_show_for_everyone)) { Core.moderate(line.handle, MOD_UNHIDE) })
            } else {
                add(
                    RowEntry(
                        "eye",
                        stringResource(R.string.chat_hide_for_everyone),
                        stringResource(R.string.chat_hide_for_everyone_detail),
                    ) { Core.moderate(line.handle, MOD_HIDE) },
                )
            }
            add(RowEntry("ban", stringResource(R.string.common_remove_for_everyone)) { state.removing = line })
        }

        add(RowEntry("trash-can", stringResource(R.string.common_delete), tag = TestTags.MESSAGE_DELETE) { state.deleting = line })
    }
}

// ATT-083, ATT-084: a large file names its cost, and the user can drop
// it. ATT-157: an original says that it keeps its metadata.
@Composable
private fun PendingSendSheet(conversation: Conversation) {
    val context = LocalContext.current

    Core.pendingSend?.takeIf { it.conversation == conversation }?.let { pending ->
        val notes = buildList {
            if (pending.bytes > LARGE_FILE_WARN) {
                add(stringResource(R.string.chat_send_uses_data, Files.uplink(context, pending.bytes)))
            }
            if (pending.bytes < 0) add(stringResource(R.string.chat_file_has_no_size))
            if (pending.isOriginal) add(UiText.get(R.string.umbra_ui_att_157))
        }

        ActionSheet(
            if (pending.bytes > 0) {
                stringResource(R.string.chat_send_size_question, Files.size(context, pending.bytes))
            } else {
                stringResource(R.string.chat_send_this_file_question)
            },
            listOf(
                RowEntry("paper-plane", stringResource(R.string.common_send), tag = TestTags.ATTACH_CONFIRM) {
                    Core.confirmSend(pending)
                },
            ),
            note = notes.joinToString(" "),
            onDismiss = { Core.cancelSend() },
        )
    }
}

@Composable
private fun RemoveSheet(state: ChatState) {
    state.removing?.let { line ->
        ActionSheet(
            stringResource(R.string.chat_remove_this_message_question),
            listOf(RowEntry("ban", stringResource(R.string.common_remove_for_everyone)) { Core.moderate(line.handle, MOD_REMOVE) }),
            // GRP-087: a remove is not reversible, and the sheet says so.
            note = UiText.get(R.string.umbra_ui_grp_087),
            onDismiss = { state.removing = null },
        )
    }
}

@Composable
private fun DeleteSheet(state: ChatState) {
    state.deleting?.let { line ->
        // DEV-127, DEV-128: two labels, and neither looks the safer one.
        val entries = buildList {
            add(
                RowEntry(
                    "trash-can",
                    stringResource(R.string.common_delete_on_my_devices),
                    tag = TestTags.MESSAGE_DELETE_FOR_ME,
                ) { state.deletingOwn = line },
            )
            // A contact takes a deletion for a message of this device alone.
            if (line.info.outgoing) {
                add(
                    RowEntry(
                        "trash-can",
                        stringResource(R.string.chat_delete_for_everyone),
                        tag = TestTags.MESSAGE_DELETE_FOR_EVERYONE,
                    ) { state.deletingAll = line },
                )
            }
        }

        ActionSheet(stringResource(R.string.chat_delete_this_message_question), entries, onDismiss = { state.deleting = null })
    }
}

@Composable
private fun DeleteOwnSheet(state: ChatState) {
    state.deletingOwn?.let { line ->
        ActionSheet(
            stringResource(R.string.common_delete_on_my_devices_question),
            listOf(
                RowEntry(
                    "trash-can",
                    stringResource(R.string.common_delete_on_my_devices),
                    tag = TestTags.MESSAGE_DELETE_CONFIRM,
                ) {
                    Core.deleteForMe(line.handle)
                    // DEV-129: the view says which deletion ran.
                    state.notice = UiText.get(R.string.common_deleted_on_your_devices)
                },
            ),
            note = stringResource(R.string.chat_delete_on_my_devices_note),
            onDismiss = { state.deletingOwn = null },
        )
    }
}

@Composable
private fun DeleteAllSheet(chat: Chat, state: ChatState) {
    state.deletingAll?.let { line ->
        ActionSheet(
            stringResource(R.string.chat_delete_for_everyone_question),
            listOf(
                RowEntry(
                    "trash-can",
                    stringResource(R.string.chat_delete_for_everyone),
                    tag = TestTags.MESSAGE_DELETE_CONFIRM,
                ) {
                    if (state.answered?.key == line.key) state.answered = null
                    // DEV-129: the view says which deletion ran, after the
                    // core took the request.
                    val asked = if (chat.isGroup) {
                        UiText.get(R.string.chat_asked_each_member_to_delete)
                    } else {
                        UiText.get(R.string.chat_asked_contact_to_delete, chat.title)
                    }
                    Core.deleteForEveryone(line.handle, onAsked = { state.notice = asked }) {
                        state.notice = UiText.get(R.string.chat_wait_between_deletions)
                    }
                },
            ),
            // DEV-126: each limit of a deletion for the other party. The
            // spread of a sweep (DEV-107) has no action here, since one
            // deletion goes to one conversation at once.
            note = (
                if (chat.isGroup) {
                    stringResource(R.string.chat_delete_for_everyone_group_note)
                } else {
                    UiText.get(R.string.umbra_ui_dev_126)
                }
            ) + if (line.info.file != null) "\n\n" + UiText.get(R.string.umbra_ui_dev_126_file) else "",
            onDismiss = { state.deletingAll = null },
        )
    }
}

@Composable
private fun ChatTopBar(chat: Chat, state: ChatState, onBack: () -> Unit, push: (Screen) -> Unit) {
    // The name leads to the details of the contact, and that view holds
    // each action of a conversation. The search sits beside it.
    BackBar(
        chat.title,
        subtitle = when {
            state.threadOf != null -> stringResource(R.string.chat_thread)
            chat.isGroup -> groupSubtitle(chat)
            chat.conversation.id.toList() in Core.typingNow -> stringResource(R.string.chat_typing)
            else -> null
        },
        onBack = { if (state.threadOf != null) state.threadOf = null else onBack() },
        isVerified = chat.isVerified,
        leading = { Avatar(chat, size = 36) },
        onTitle = {
            push(
                if (chat.isGroup) {
                    Screen.GroupDetails(chat.conversation)
                } else {
                    Screen.ContactDetails(chat.conversation)
                },
            )
        },
        actions = {
            IconAction("magnifying-glass", stringResource(R.string.common_search), tag = TestTags.CHAT_SEARCH) {
                push(Screen.Search(chat.conversation))
            }
        },
    )
}

/** The lines under the top bar that say why a message does not arrive. */
@Composable
private fun ChatBanners(chat: Chat, isQueueFull: Boolean) {
    // GRP-199, GRP-200: the line ends at the first answer of a relay.
    if (chat.isUnreachable) {
        Box(Modifier.padding(start = PressInset, end = PressInset, top = 8.dp)) {
            Note(UiText.get(R.string.umbra_ui_grp_199))
        }
    }

    if (isQueueFull) {
        Box(Modifier.padding(start = PressInset, end = PressInset, top = 8.dp)) {
            Note(UiText.get(R.string.umbra_ui_imp_082))
        }
    }
}

@Composable
private fun MessageList(
    modifier: Modifier,
    chat: Chat,
    state: ChatState,
    lines: List<Line>,
    listState: LazyListState,
    save: (Line) -> Unit,
    push: (Screen) -> Unit,
    jumpTo: (List<Byte>) -> Unit,
) {
    val readUpTo = lines.indexOfLast { it.info.outgoing && it.info.delivery.toInt() == READ }
    val replyCounts = remember(lines) { lines.mapNotNull { it.threadKey }.groupingBy { it }.eachCount() }
    val memberNames = state.memberNames
    val revealed = state.revealed

    // GRP-050, GRP-070, GRP-089: each change of a group shows at its time.
    val notes = remember(state.modNotes, state.rosterNotes, memberNames, state.ownIndex) {
        chatNotes(state.modNotes, state.rosterNotes, memberNames, self = state.ownIndex)
    }

    // Part 11 §11.9.6: a hidden message shows no text until the user
    // opens it, and the quote of a reply to it shows none either.
    val hiddenKeys = remember(lines) { lines.filter { it.info.moderation == MOD_HIDE }.map { it.key }.toSet() }
    val isStillHidden = { key: List<Byte> -> key in hiddenKeys && key !in revealed }
    LazyColumn(
        state = listState,
        modifier = modifier.fillMaxWidth().padding(horizontal = 16.dp).tagged(TestTags.CHAT_LIST),
    ) {
        item { EncryptedChip() }

        // GRP-050: a chat that shows no message shows each note also,
        // as the join of a member of a new group. The notes below sit
        // beside a line, thus they need one.
        val thread = state.threadOf
        val showsNoLine = lines.none { thread == null || it.key == thread || it.threadKey == thread }
        if (showsNoLine) {
            items(notes) { note -> TaggedNote(note) }
        }

        // The key keeps the state of a bubble, as its slide, with its message.
        itemsIndexed(lines, key = { _, line -> line.key }) { index, line ->
            // A thread shows its root and its replies alone.
            if (state.threadOf != null && line.key != state.threadOf && line.threadKey != state.threadOf) return@itemsIndexed

            val before = lines.getOrNull(index - 1)
            if (before == null || !isSameDay(before.info.clockAtMs, line.info.clockAtMs)) {
                DayLabel(line.info.clockAtMs.toLong())
            }
            if (!line.info.outgoing && line.info.storedAtMs == state.newFrom) NewLabel()

            // GRP-089: each moderation epoch shows at its time.
            if (index == 0) {
                for (note in notes.filter { it.atMs < line.info.storedAtMs }) TaggedNote(note)
            }

            // DEV-207: a timer change is a row of the conversation.
            if (line.info.timer != null) {
                TimerLine(line, chat)
            } else if (line.info.forwardPolicy != null) {
                // DEV-324: a policy change is a row of the conversation.
                ForwardLine(line, chat)
            } else if (line.info.cleared) {
                ClearedLine(chat)
            } else Bubble(
                line,
                chat,
                isFlashed = state.flashed == line.key,
                // A press opens a photo that is there, and it starts a
                // transfer that failed again. A press on an answer leads to
                // the message that it answers.
                onQuote = tapAction(line, chat.conversation, state, save, push, jumpTo),
                onLongPress = { state.chosen = line },
                // A placeholder has no content to answer, and a hidden
                // message that the user did not open gives none.
                onReply = if (line.info.deleted || isStillHidden(line.key)) null else ({ state.answered = line }),
                isRevealed = line.key in revealed,
                isQuoteHidden = line.quote?.let { isStillHidden(it.key) } == true,
                mayVote = !state.isObserver(chat),
                // A group names the sender of a run of its messages.
                author = line.info.sender?.takeIf {
                    chat.isGroup && (before == null || before.info.outgoing || before.info.sender != it)
                }?.let { memberNames[it] ?: stringResource(R.string.common_member_number, it.toInt()) },
                // A quote in a group names the member who wrote it.
                quoteAuthor = line.quote?.let { quote ->
                    when {
                        quote.isOutgoing -> stringResource(R.string.common_you)
                        chat.isGroup -> quote.sender?.let { memberNames[it] ?: stringResource(R.string.common_member_number, it.toInt()) }
                        else -> chat.title
                    }
                },
            )

            // WIR-273: a root names its replies, and a tap opens them.
            val replies = replyCounts[line.key] ?: 0
            if (replies > 0 && state.threadOf == null) {
                RepliesLink(replies) { state.threadOf = line.key }
            }

            // The contact saw each message up to this one. The mark
            // sits under it and under no other, as a read marker does.
            if (index == readUpTo) ReadMark(chat)

            val next = lines.getOrNull(index + 1)
            for (note in notes) {
                if (note.atMs >= line.info.storedAtMs && (next == null || note.atMs < next.info.storedAtMs)) {
                    TaggedNote(note)
                }
            }
        }
    }
}

@Composable
private fun EncryptedChip() {
    // One line, and no more: the top of a conversation is for
    // its messages.
    Box(Modifier.fillMaxWidth().padding(top = 8.dp), contentAlignment = Alignment.Center) {
        Row(
            Modifier
                .background(Palette.Incoming, CircleShape)
                .padding(horizontal = 12.dp, vertical = 5.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            FaIcon("lock", size = 10.dp, tint = Palette.TextSecondary)
            Spacer(Modifier.width(6.dp))
            Text(
                stringResource(R.string.chat_end_to_end_encrypted),
                style = MaterialTheme.typography.labelSmall,
                color = Palette.TextSecondary,
            )
        }
    }
}

/** What a tap on the bubble of [line] does, or null for no action. */
private fun tapAction(
    line: Line,
    conversation: Conversation,
    state: ChatState,
    save: (Line) -> Unit,
    push: (Screen) -> Unit,
    jumpTo: (List<Byte>) -> Unit,
): (() -> Unit)? = when {
    line.info.deleted -> null
    // A tap opens a hidden message on this device alone.
    line.info.moderation == MOD_HIDE && line.key !in state.revealed -> ({ state.revealed.add(line.key) })
    // IMP-167: a tap fetches a file that waits above the
    // limit, and a file that failed.
    // ATT-050: an expired file has nothing to fetch.
    isExpired(line) -> null
    line.info.file?.state?.toInt() == FILE_FAILED ||
        line.info.file?.state?.toInt() == FILE_HELD -> ({ Core.fetchFile(line.handle) })
    line.info.file?.state?.toInt() == FILE_READY -> when (line.info.file?.mimeClass) {
        CLASS_IMAGE -> ({ push(Screen.Photo(conversation, line)) })
        CLASS_VIDEO -> ({ push(Screen.Video(conversation, line)) })
        CLASS_VOICE, CLASS_AUDIO -> ({ VoicePlayer.toggle(line) })
        else -> ({ save(line) })
    }
    // NET-146: a tap shows the links of the message.
    Links.ranges(line.text).isNotEmpty() -> ({ state.linksOf = line })
    else -> line.quote?.let { quote -> { jumpTo(quote.key) } }
}

@Composable
private fun RepliesLink(replies: Int, onOpen: () -> Unit) {
    Text(
        pluralStringResource(R.plurals.chat_replies, replies, replies),
        style = MaterialTheme.typography.labelMedium,
        color = Palette.Action,
        modifier = Modifier
            .padding(start = 12.dp, bottom = 4.dp)
            .minimumInteractiveComponentSize()
            .press(role = Role.Button, onClick = onOpen),
    )
}

/** The lines between the list and the composer. */
@Composable
private fun ChatNotices(chat: Chat, state: ChatState) {
    state.notice?.let {
        Box(Modifier.padding(horizontal = PressInset)) { Note(it, tag = TestTags.CHAT_NOTICE) }
    }

    // DEV-126: the limits of an edit show while the user edits. They go
    // at the confirmation and at the cancel, and they wait for no relay.
    if (state.edited != null) {
        Box(Modifier.padding(horizontal = PressInset)) {
            Note(
                UiText.get(
                    if (chat.isGroup) R.string.umbra_ui_dev_126_edit_group else R.string.umbra_ui_dev_126_edit,
                ),
            )
        }
    }
}

/** The sheet of the plus, and the pickers that it starts. */
@Composable
private fun AttachSheet(chat: Chat, state: ChatState, push: (Screen) -> Unit) {
    val context = LocalContext.current
    val conversation = chat.conversation
    val composer = state.composer

    // WIR-535: the text of the composer goes with a file as its
    // caption. A caption above CAPTION_MAX stays in the composer, and
    // the file does not go.
    val takeCaption = takeCaption@{
        val chars = composer.take() ?: CharArray(0)

        if (utf8Length(chars) > CAPTION_MAX) {
            composer.set(chars)
            chars.fill('\u0000')
            state.notice = UiText.get(R.string.chat_caption_too_long)
            return@takeCaption null
        }

        chars
    }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { picked ->
        if (picked != null) {
            Core.sendPhoto(context, conversation, picked, takeCaption() ?: return@rememberLauncherForActivityResult)
            state.jumpsAtNextLoad = true
        }
    }
    val videoPicker = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { picked ->
        if (picked != null) {
            Core.sendVideo(context, conversation, picked, takeCaption() ?: return@rememberLauncherForActivityResult)
            state.jumpsAtNextLoad = true
        }
    }
    val audioPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { picked ->
        if (picked != null) {
            Core.sendAudio(context, conversation, picked, takeCaption() ?: return@rememberLauncherForActivityResult)
            state.jumpsAtNextLoad = true
        }
    }
    val filePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { picked ->
        if (picked != null) {
            Core.sendDocument(context, conversation, picked, takeCaption() ?: return@rememberLauncherForActivityResult)
            state.jumpsAtNextLoad = true
        }
    }

    if (state.isAttaching) {
        // The pickers of the platform give this app the picked item alone,
        // and no access to the gallery or to the files.
        val entries = buildList {
            add(
                RowEntry("image", stringResource(R.string.common_photo), tag = TestTags.ATTACH_PHOTO) {
                    Core.awaitsResult()
                    picker.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly))
                },
            )
            if (Files.canSendVideo) {
                add(
                    RowEntry("film", stringResource(R.string.common_video), tag = TestTags.ATTACH_VIDEO) {
                        Core.awaitsResult()
                        videoPicker.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.VideoOnly))
                    },
                )
                add(RowEntry("music", stringResource(R.string.chat_audio), tag = TestTags.ATTACH_AUDIO) {
                    Core.awaitsResult()
                    audioPicker.launch(arrayOf("audio/*"))
                })
            }
            add(RowEntry("file", stringResource(R.string.common_file), tag = TestTags.ATTACH_FILE) {
                Core.awaitsResult()
                filePicker.launch(arrayOf("*/*"))
            })
            // GRP-149: a group above POLL_GROUP_MAX members takes no poll.
            if (!chat.isGroup || chat.members <= POLL_GROUP_MAX) {
                add(
                    RowEntry("chart-bar", stringResource(R.string.chat_poll), tag = TestTags.ATTACH_POLL) {
                        push(Screen.NewPoll(conversation))
                    },
                )
            }
        }

        ActionSheet(stringResource(R.string.common_attach), entries, onDismiss = { state.isAttaching = false })
    }
}

// GRP-210: a group whose two relays hold it no more takes no new
// message, and the composer would promise one. A group that
// removed this device takes none either.
@Composable
private fun stoppedNote(chat: Chat, ownRole: FfiRole?): String? = when {
    // DEV-181: a removed device that owns no channel reaches no contact.
    Core.removedFromSet && !Core.ownsChannels -> stringResource(R.string.main_removed_from_set)
    // GRP-297: the keys of the group moved on while this device was
    // away, and no member could give them to it.
    chat.isLapsed ->
        stringResource(R.string.common_group_lapsed_note)
    chat.isClosed -> stringResource(R.string.common_group_closed_note)
    // GRP-373, GRP-374: a removed device took the index of this member.
    chat.isReturning ->
        stringResource(R.string.common_group_returning_note)
    chat.needsInvitation -> UiText.get(R.string.umbra_ui_grp_374)
    chat.isGroup && !chat.isMember ->
        stringResource(R.string.chat_no_longer_member)
    // An observer reads the group and posts nothing to it.
    chat.isGroup && ownRole == FfiRole.OBSERVER -> stringResource(R.string.chat_role_observer)
    else -> null
}

@Composable
private fun AudioEncodingRow(conversation: Conversation) {
    // The encode of a long audio file takes time, and the user can end
    // it.
    if (Core.audioEncoding == conversation) {
        Row(
            Modifier.fillMaxWidth().padding(horizontal = PressInset, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(Modifier.weight(1f)) { WorkingRow(stringResource(R.string.chat_audio_prepares)) }
            InlineButton(stringResource(R.string.chat_stop_audio), tag = TestTags.CHAT_AUDIO_STOP) {
                Core.stopAudio()
            }
        }
    }
}

/** The input row: the box of the field, and the send button. */
@Composable
private fun Composer(chat: Chat, state: ChatState, onRecord: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
        // The send button stays beside the line of the text.
        verticalAlignment = Alignment.Bottom,
    ) {
        ComposerBox(Modifier.weight(1f), chat, state)

        Spacer(Modifier.width(8.dp))

        SendButton(chat.conversation, state, onRecord)
    }
}

@Composable
private fun ComposerBox(modifier: Modifier, chat: Chat, state: ChatState) {
    // The answer is a part of the composer: the box of the field
    // grows upward and holds the name at its top.
    Column(modifier.background(Palette.Incoming, RoundedCornerShape(24.dp))) {
        ComposerHeaderSlot(chat, state)

        val active = state.recording
        if (active != null) {
            RecordingBar(
                active,
                onDiscard = {
                    active.discard()
                    state.recording = null
                },
                modifier = Modifier.heightIn(min = 48.dp),
            )
        } else Row(verticalAlignment = Alignment.Bottom) {
            // The plus sits inside the box, and it opens
            // the sheet of a photo, a video, and a file.
            Box(
                Modifier
                    .padding(start = 4.dp)
                    .size(48.dp)
                    .clip(CircleShape)
                    .tagged(TestTags.CHAT_ATTACH)
                    .press(role = Role.Button, label = stringResource(R.string.common_attach)) { state.isAttaching = true },
                contentAlignment = Alignment.Center,
            ) { FaIcon("plus", label = stringResource(R.string.common_attach), size = 18.dp, tint = Palette.TextSecondary) }

            Box(
                Modifier
                    .weight(1f)
                    .heightIn(min = 48.dp)
                    .padding(start = 2.dp, end = 18.dp, top = 12.dp, bottom = 12.dp),
                contentAlignment = Alignment.CenterStart,
            ) {
                // With no network the record waits in the store.
                PlatformInput(
                    state.composer,
                    hint = stringResource(R.string.common_message),
                    isPassphrase = false,
                    modifier = Modifier.fillMaxWidth().tagged(TestTags.CHAT_INPUT),
                    maxLines = 5,
                )
            }
        }
    }
}

/** The header of an answer or an edit, at the top of the box of the field. */
@Composable
private fun ColumnScope.ComposerHeaderSlot(chat: Chat, state: ChatState) {
    AnimatedVisibility(
        visible = state.answered != null || state.edited != null,
        enter = expandVertically() + fadeIn(),
        exit = shrinkVertically() + fadeOut(),
    ) {
        // The words stay for the time of the exit.
        val header = remember { mutableStateOf("reply" to "") }
        val quoted = remember { mutableStateOf(CharArray(0)) }

        // A reply in a group names the member who wrote the message.
        state.answered?.let {
            header.value = "reply" to when {
                it.info.outgoing -> stringResource(R.string.common_you)
                chat.isGroup -> it.info.sender?.let { sender -> state.memberNames[sender] ?: stringResource(R.string.common_member_number, sender.toInt()) } ?: chat.title
                else -> chat.title
            }
            quoted.value = quoteWords(it)
        }
        if (state.edited != null) {
            header.value = "pen" to stringResource(R.string.chat_edit_message)
            quoted.value = CharArray(0)
        }

        ComposerHeader(header.value.first, header.value.second, quoted.value) {
            state.endEdit()
            state.answered = null
        }
    }
}

@Composable
private fun SendButton(conversation: Conversation, state: ChatState, onRecord: () -> Unit) {
    val composer = state.composer

    // An empty composer records a voice message in the place of a
    // send. An answer and an edit take a text.
    val offersVoice = state.recording == null && composer.isEmpty && state.answered == null && state.edited == null &&
        Files.canSendVideo
    val sendLabel = stringResource(if (offersVoice) R.string.chat_record_voice_message else R.string.common_send)

    Box(
        Modifier
            .size(48.dp)
            .clip(CircleShape)
            .background(Palette.Action)
            .tagged(TestTags.CHAT_SEND)
            .press(role = Role.Button, label = sendLabel) {
                val active = state.recording
                if (active != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    state.recording = null
                    Core.sendVoice(conversation, active)
                    state.jumpsAtNextLoad = true
                    return@press
                }

                if (offersVoice) {
                    onRecord()
                    return@press
                }

                composer.take()?.let { text -> sendText(conversation, state, text) }
            },
        contentAlignment = Alignment.Center,
    ) {
        // An edit ends with a check, and a message with the plane.
        val icon = when {
            state.edited != null -> "check"
            offersVoice -> "microphone"
            else -> "paper-plane"
        }

        FaIcon(icon, label = sendLabel, size = 18.dp, tint = Palette.OnAction)
    }
}

/** Sends [text] as a new message, or as the new text of the edited message. */
private fun sendText(conversation: Conversation, state: ChatState, text: CharArray) {
    val composer = state.composer

    // The core wipes `text`, thus the view keeps a
    // copy until the core tells the result. A text
    // that the user typed after the send stays.
    val copy = state.unsent.hold(text)
    val target = state.edited
    val answers = state.answered
    if (target != null) {
        Core.edit(
            conversation,
            target.handle,
            text,
            onFailed = {
                state.unsent.end(copy) { kept ->
                    // The edit starts again, and a
                    // text that the user typed
                    // after it waits as a draft.
                    if (state.edited == null) {
                        state.heldDraft = composer.copy().takeIf { it.isNotEmpty() }
                        state.edited = target
                        state.putText(kept)
                    }
                }
            },
            onSent = { state.unsent.end(copy) },
        )
    } else {
        Core.send(
            conversation,
            text,
            answers?.handle,
            onFailed = {
                state.unsent.end(copy) { kept ->
                    if (composer.isEmpty && state.edited == null) {
                        state.putText(kept)
                        state.answered = answers
                    }
                }
            },
            onSent = { state.unsent.end(copy) },
        )
        state.jumpsAtNextLoad = true
    }

    state.answered = null
    state.edited = null
    state.putBackDraft()
}

/** A note of the conversation, with the name that a test finds it by. */
@Composable
private fun TaggedNote(note: ChatNote) {
    Box(Modifier.tagged(TestTags.CHAT_NOTE)) { NoteLine(note) }
}

/**
 * The texts of the sends and the edits that have no result yet. The core
 * wipes the text that it takes, thus the view keeps a copy until the core
 * tells the result. Each copy is zeros after its result, and after the
 * view left.
 */
private class UnsentText {
    private val held = mutableListOf<CharArray>()
    private var isShown = true

    /** A copy of `sent`, which stays until [end]. */
    fun hold(sent: CharArray): CharArray {
        val copy = sent.copyOf()
        held.add(copy)
        return copy
    }

    /** Ends a copy. A view that is still there gets the text first. */
    fun end(copy: CharArray, onKept: ((CharArray) -> Unit)? = null) {
        if (isShown) onKept?.invoke(copy)
        copy.fill('\u0000')
        held.removeAll { it === copy }
    }

    fun wipe() {
        isShown = false
        held.forEach { it.fill('\u0000') }
        held.clear()
    }
}

/**
 * IMP-056: a copied message is marked as sensitive, thus the platform shows
 * no preview of it. The text goes from its array, and this code makes no
 * `String` of it.
 */
private fun copyMessage(context: Context, text: CharArray) {
    val clip = ClipData.newPlainText(UiText.get(R.string.chat_clipboard_label), CharBuffer.wrap(text))
    clip.description.extras = PersistableBundle().apply {
        putBoolean("android.content.extra.IS_SENSITIVE", true)
    }

    context.getSystemService(ClipboardManager::class.java).setPrimaryClip(clip)
}

private fun isSameDay(a: ULong, b: ULong): Boolean {
    val day = DateUtils.DAY_IN_MILLIS
    val zone = java.util.TimeZone.getDefault()
    val dayOf = { at: Long -> (at + zone.getOffset(at)) / day }

    return dayOf(a.toLong()) == dayOf(b.toLong())
}

@Composable
private fun DayLabel(atMs: Long) {
    val context = LocalContext.current
    val label = if (DateUtils.isToday(atMs)) {
        stringResource(R.string.chat_today)
    } else {
        DateUtils.formatDateTime(context, atMs, DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_SHOW_WEEKDAY)
    }

    Box(Modifier.fillMaxWidth().padding(vertical = 8.dp), contentAlignment = Alignment.Center) {
        Text(label, style = MaterialTheme.typography.labelSmall, color = Palette.TextSecondary)
    }
}

/** The line above the first message that the user did not see yet. */
@Composable
private fun NewLabel() {
    Row(
        Modifier.fillMaxWidth().padding(vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        HorizontalDivider(Modifier.weight(1f), color = Palette.Action.copy(alpha = 0.35f))
        Text(
            stringResource(R.string.chat_new_label),
            style = MaterialTheme.typography.labelMedium,
            color = Palette.Action,
            modifier = Modifier.padding(horizontal = 12.dp),
        )
        HorizontalDivider(Modifier.weight(1f), color = Palette.Action.copy(alpha = 0.35f))
    }
}

@Composable
private fun Bubble(
    line: Line,
    chat: Chat,
    isFlashed: Boolean,
    onQuote: (() -> Unit)?,
    onLongPress: () -> Unit,
    onReply: (() -> Unit)?,
    isRevealed: Boolean = false,
    isQuoteHidden: Boolean = false,
    mayVote: Boolean = true,
    author: String? = null,
    quoteAuthor: String? = null,
) {
    val isOutgoing = line.info.outgoing

    // A slide to the right answers the message. The bubble follows the
    // finger a short way, and it springs back at the release.
    // A drag step sets the offset at once. A step in a later coroutine can
    // run after the release and stop the spring, and the bubble stays out.
    var slide by remember { mutableFloatStateOf(0f) }
    var springBack by remember { mutableStateOf<Job?>(null) }
    val scope = rememberCoroutineScope()
    val haptics = LocalHapticFeedback.current
    val reach = with(LocalDensity.current) { SLIDE_REACH.toPx() }
    val isPast = slide >= reach * SLIDE_POINT

    // The tick tells the finger that a release now starts the answer.
    LaunchedEffect(isPast) {
        if (isPast) haptics.performHapticFeedback(HapticFeedbackType.LongPress)
    }

    val drag = rememberDraggableState { delta ->
        // The finger moves more than the bubble, thus the end feels firm.
        slide = (slide + delta * 0.55f).coerceIn(0f, reach)
    }

    // A jump to a message shows it for a moment, and the mark fades.
    val flash by animateColorAsState(
        if (isFlashed) Palette.Action.copy(alpha = 0.22f) else Color.Transparent,
        tween(durationMillis = if (isFlashed) 120 else 700),
        label = "jump flash",
    )

    Box(
        Modifier.fillMaxWidth().draggable(
            state = drag,
            enabled = onReply != null,
            orientation = Orientation.Horizontal,
            onDragStarted = { springBack?.cancel() },
            onDragStopped = {
                if (slide >= reach * SLIDE_POINT) onReply?.invoke()

                // The bubble scope runs the spring, thus a cancel of the gesture cannot stop it.
                springBack = scope.launch {
                    animate(slide, 0f, animationSpec = spring(stiffness = Spring.StiffnessMediumLow)) { value, _ ->
                        slide = value
                    }
                }
            },
        ),
        contentAlignment = Alignment.CenterStart,
    ) {
        // The arrow grows behind the bubble as the slide goes on.
        val progress = (slide / (reach * SLIDE_POINT)).coerceIn(0f, 1f)
        FaIcon(
            "reply",
            size = 18.dp,
            tint = Palette.Action,
            modifier = Modifier.padding(start = 6.dp).graphicsLayer {
                alpha = progress
                scaleX = 0.6f + 0.4f * progress
                scaleY = 0.6f + 0.4f * progress
            },
        )

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .offset { IntOffset(slide.roundToInt(), 0) }
                .padding(vertical = 4.dp),
            horizontalArrangement = if (isOutgoing) Arrangement.End else Arrangement.Start,
        ) {
            Column(horizontalAlignment = if (isOutgoing) Alignment.End else Alignment.Start) {
                // The text is a view of the platform, thus the press area lies above
                // the content, as in a row of the chat list. A press on an answer
                // leads to the message that it answers.
                // The time line of a voice message takes its own touch, thus
                // a tap there moves the message. A bubble with a view of the
                // platform, as a caption or a quote, keeps the area above it.
                val file = line.info.file
                val isVoiceAlone = !line.info.deleted && line.text.isEmpty() && !line.isReply && file != null &&
                    file.state.toInt() == FILE_READY &&
                    (file.mimeClass == CLASS_VOICE || file.mimeClass == CLASS_AUDIO)

                PressOver(
                    Modifier
                        .widthIn(max = 300.dp)
                        .tagged(if (isOutgoing) TestTags.CHAT_BUBBLE_OUT else TestTags.CHAT_BUBBLE_IN)
                        .clip(RoundedCornerShape(16.dp))
                        .drawWithContent {
                            drawContent()
                            drawRect(flash)
                        },
                    onClick = onQuote,
                    longLabel = stringResource(R.string.chat_message_actions),
                    onLongClick = onLongPress,
                    // The options of a poll take their own press.
                    isOver = line.poll == null && !isVoiceAlone,
                ) { BubbleContent(line, chat, isRevealed, isQuoteHidden, mayVote, author, quoteAuthor) }
                if (line.reactions.isNotEmpty()) ReactionPills(line)
            }
        }
    }
}

/** The six reactions of the sheet, the first choices of the other messengers. */
private val QUICK_REACTIONS = listOf("\u2764\uFE0F", "\uD83D\uDC4D", "\uD83D\uDC4E", "\uD83D\uDE02", "\uD83D\uDE2E", "\uD83D\uDE22")

/** One row of reactions at the top of the sheet of a message. */
@Composable
private fun QuickReactions(held: List<MsgReaction>, onPick: (String) -> Unit) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        for (emoji in QUICK_REACTIONS) {
            val isMine = held.any { it.mine && it.emoji == emoji }
            Box(
                Modifier
                    .size(48.dp)
                    .clip(CircleShape)
                    .background(if (isMine) Palette.Container else Color.Transparent)
                    .tagged(TestTags.MESSAGE_REACT)
                    .press(role = Role.Button, label = if (isMine) stringResource(R.string.chat_remove_reaction, emoji) else stringResource(R.string.chat_react, emoji)) {
                        onPick(emoji)
                    },
                contentAlignment = Alignment.Center,
            ) { Text(emoji, fontSize = 24.sp) }
        }
    }
}

/**
 * The reactions under a bubble: one pill for each emoji, with a count when
 * the two parties chose it. A press adds the reaction of this device or
 * takes it away.
 */
@Composable
private fun ReactionPills(line: Line) {
    Row(
        Modifier.padding(top = 4.dp, start = 6.dp, end = 6.dp),
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        for ((emoji, parties) in line.reactions.groupBy { it.emoji }) {
            val isMine = parties.any { it.mine }
            val shape = RoundedCornerShape(12.dp)
            Row(
                Modifier
                    .clip(shape)
                    .background(if (isMine) Palette.Container else Palette.Surface)
                    .border(1.dp, if (isMine) Palette.Action else Palette.Divider, shape)
                    .tagged(TestTags.CHAT_REACTION)
                    .press(role = Role.Button, label = if (isMine) stringResource(R.string.chat_remove_reaction, emoji) else stringResource(R.string.chat_react, emoji)) {
                        Core.react(line.handle, emoji)
                    }
                    .padding(horizontal = 10.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(emoji, fontSize = 14.sp)
                if (parties.size > 1) {
                    Spacer(Modifier.width(4.dp))
                    Text("${parties.size}", style = MaterialTheme.typography.labelSmall, color = Palette.TextSecondary)
                }
            }
        }
    }
}

/** How far a bubble follows a slide, and the part of that way that answers. */
private val SLIDE_REACH = 72.dp
private const val SLIDE_POINT = 0.8f

@Composable
private fun BubbleContent(
    line: Line,
    chat: Chat,
    isRevealed: Boolean = false,
    isQuoteHidden: Boolean = false,
    mayVote: Boolean = true,
    author: String? = null,
    quoteAuthor: String? = null,
) {
    val isOutgoing = line.info.outgoing

    // Part 11 §11.9.6: a hidden message shows its placeholder until a tap.
    val isHidden = line.info.moderation == MOD_HIDE && !isRevealed
    val isGone = line.info.deleted || isHidden

    // A photo and a video fill the bubble to a thin rim, as each messenger
    // shows one. A file sits in a bubble as a text does.
    val shownClass = line.info.file?.mimeClass
    val isPhoto = !line.info.deleted && (shownClass == CLASS_IMAGE || shownClass == CLASS_VIDEO)

    Column(
        modifier = Modifier
            .background(if (isOutgoing) Palette.Container else Palette.Incoming)
            // The quote spans the bubble, thus the bubble is as wide as its
            // widest part.
            .width(IntrinsicSize.Max)
            .padding(horizontal = if (isPhoto) 4.dp else 14.dp, vertical = if (isPhoto) 4.dp else 10.dp),
        horizontalAlignment = Alignment.End,
    ) {
        if (author != null) {
            Text(
                author,
                style = MaterialTheme.typography.labelMedium,
                color = Palette.Action,
                modifier = Modifier.align(Alignment.Start).padding(bottom = 2.dp),
            )
        }

        if (isHidden) {
            Row(Modifier.align(Alignment.Start), verticalAlignment = Alignment.CenterVertically) {
                FaIcon("eye", size = 13.dp, tint = Palette.TextSecondary)
                Spacer(Modifier.width(8.dp))
                Text(
                    stringResource(R.string.chat_role_hid_message, roleWord(line.info.moderatorRole)),
                    style = MaterialTheme.typography.bodyMedium,
                    fontStyle = FontStyle.Italic,
                    color = Palette.TextSecondary,
                )
            }
        } else if (line.info.deleted) {
            // The placeholder of Part 7 §7.5.6. It names the party only
            // where this device held the message (DEV-102, DEV-103).
            Row(
                Modifier.align(Alignment.Start).tagged(TestTags.CHAT_BUBBLE_GONE),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                FaIcon("ban", size = 13.dp, tint = Palette.TextSecondary)
                Spacer(Modifier.width(8.dp))
                Text(
                    when {
                        line.info.moderation == MOD_REMOVE -> stringResource(R.string.chat_role_removed_message, roleWord(line.info.moderatorRole))
                        isOutgoing -> stringResource(R.string.chat_you_deleted_message)
                        else -> stringResource(R.string.chat_message_was_deleted)
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    fontStyle = FontStyle.Italic,
                    color = Palette.TextSecondary,
                )
            }
        } else if (line.isReply) {
            val quote = line.quote
            QuoteBlock(
                author = quoteAuthor,
                text = quote?.text,
                isHidden = isQuoteHidden,
                modifier = Modifier.fillMaxWidth().padding(bottom = 6.dp),
            )
        }

        // The text starts at the left edge, and the time sits at the right.
        val file = line.info.file
        if (!isGone && file != null) {
            when (file.mimeClass) {
                CLASS_IMAGE -> PhotoTile(line, file, Modifier.align(Alignment.Start).tagged(TestTags.MESSAGE_PHOTO))
                CLASS_VIDEO -> VideoTile(line, file, Modifier.align(Alignment.Start).tagged(TestTags.MESSAGE_VIDEO))
                CLASS_VOICE, CLASS_AUDIO -> VoiceTile(line, file, Modifier.align(Alignment.Start).tagged(TestTags.MESSAGE_VOICE))
                // ATT-193: a class that this device does not know is a file.
                else -> FileTile(line, file, Modifier.align(Alignment.Start).tagged(TestTags.MESSAGE_FILE))
            }
            Spacer(Modifier.height(4.dp))
            // WIR-535: the caption sits under the file.
            if (line.text.isNotEmpty()) {
                PlatformText(
                    line.text,
                    Palette.Text,
                    modifier = Modifier
                        .align(Alignment.Start)
                        .tagged(TestTags.CHAT_BUBBLE_TEXT)
                        .padding(horizontal = if (isPhoto) 10.dp else 0.dp, vertical = 2.dp),
                )
            }
        } else if (!isGone && line.poll != null) {
            PollContent(line, line.poll, Modifier.align(Alignment.Start), mayVote = mayVote)
        } else if (!isGone) {
            // WIR-177: a forward says so, and it names no earlier sender.
            if (line.info.forwardDepth.toInt() > 0) {
                Text(
                    stringResource(R.string.chat_forwarded),
                    style = MaterialTheme.typography.labelMedium,
                    color = Palette.TextSecondary,
                    modifier = Modifier.align(Alignment.Start).padding(bottom = 2.dp),
                )
            }
            // A mention of this member in a group (Part 11 §11.11).
            if (line.info.mentionsMe) {
                Text(
                    stringResource(R.string.chat_mentions_you),
                    style = MaterialTheme.typography.labelMedium,
                    color = Palette.Action,
                    modifier = Modifier.align(Alignment.Start).padding(bottom = 2.dp),
                )
            }
            PlatformText(
                line.text,
                Palette.Text,
                modifier = Modifier.align(Alignment.Start).tagged(TestTags.CHAT_BUBBLE_TEXT),
                showsLinks = true,
            )
        }

        Spacer(Modifier.height(2.dp))
        val clock = DateUtils.formatDateTime(
            LocalContext.current,
            line.info.shownAtMs,
            DateUtils.FORMAT_SHOW_TIME,
        )
        // A read message carries no word: the mark under the newest
        // one says it for each of them.
        val state = line.info.delivery.toInt()
        Text(
            // A placeholder shows its time and no state of a delivery. DEV-090:
            // an edited message says so, on the two devices.
            buildString {
                if (line.info.edited) append(stringResource(R.string.chat_edited)).append(" · ")
                append(clock)
                // WIR-463: a record that a key supply opened says so.
                if (line.info.recovered) append(" · ").append(stringResource(R.string.chat_recovered))
                // A timed message says when it goes.
                line.info.expiresAt?.let { at ->
                    append(" · ").append(leftLabel(at.toLong() - System.currentTimeMillis() / 1_000))
                }
                if (isOutgoing && state != READ && !line.info.deleted) {
                    // A file goes to the relays first, and its record follows.
                    val isUploading = file?.state?.toInt() == FILE_UPLOADING
                    val share = file?.let(::progressOf)
                    append(" · ").append(
                        when {
                            isUploading && share != null -> stringResource(R.string.chat_sending_percent, share)
                            isUploading -> stringResource(R.string.chat_sending)
                            else -> deliveryLabel(line.info.delivery, line.info.failure)
                        },
                    )
                }
            },
            style = MaterialTheme.typography.labelSmall,
            color = if (state == FAILED) Palette.Error else Palette.TextSecondary,
            // The time of a photo keeps the place that the time of a text has.
            modifier = (if (isPhoto) Modifier.padding(end = 10.dp, bottom = 4.dp) else Modifier)
                .tagged(TestTags.CHAT_BUBBLE_STATE),
        )
    }
}

/**
 * The message that a message answers, as each messenger shows it: a bar in
 * the accent color, the name of the author, and the start of the text. An
 * answer to a message that this device does not hold has no author
 * (`WIR-173`). A message that a moderator hid shows its placeholder words.
 */
@Composable
private fun QuoteBlock(author: String?, text: CharArray?, modifier: Modifier = Modifier, isHidden: Boolean = false) {
    Row(
        modifier
            .height(IntrinsicSize.Min)
            .clip(RoundedCornerShape(10.dp))
            .background(Palette.Pressed),
    ) {
        Box(Modifier.width(4.dp).fillMaxHeight().background(Palette.Action))
        Column(Modifier.padding(horizontal = 10.dp, vertical = 6.dp)) {
            if (author != null) {
                Text(
                    author,
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.SemiBold,
                    color = Palette.Action,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            if (isHidden) {
                Text(
                    stringResource(R.string.core_hidden_message),
                    style = MaterialTheme.typography.bodySmall,
                    fontStyle = FontStyle.Italic,
                    color = Palette.TextSecondary,
                )
            } else if (text == null) {
                Text(
                    stringResource(R.string.chat_message_not_on_device),
                    style = MaterialTheme.typography.bodySmall,
                    color = Palette.TextSecondary,
                )
            } else {
                PlatformText(text, Palette.TextSecondary, sizeSp = 13f, maxLines = 2)
            }
        }
    }
}

/**
 * What the composer does beside a new message, at the top of the box of the
 * field: the reply arrow with the name of the author, or the pen with "Edit
 * message", and a small way to take it back. A line divides it from the
 * text.
 */
@Composable
private fun ComposerHeader(icon: String, words: String, quoted: CharArray, onCancel: () -> Unit) {
    Column {
        Row(
            Modifier.fillMaxWidth().padding(start = 18.dp, end = 6.dp, top = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            FaIcon(icon, size = 14.dp, tint = Palette.Action)
            Spacer(Modifier.width(8.dp))
            Text(
                words,
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.SemiBold,
                color = Palette.Action,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            Box(
                Modifier.size(TouchTarget).clip(CircleShape).press(role = Role.Button, onClick = onCancel),
                contentAlignment = Alignment.Center,
            ) { FaIcon("xmark", label = stringResource(R.string.common_cancel), size = 14.dp, tint = Palette.TextSecondary) }
        }
        // The message that the answer names, in one line.
        if (quoted.isNotEmpty()) {
            PlatformText(
                quoted,
                Palette.TextSecondary,
                modifier = Modifier.padding(start = 18.dp, end = 18.dp, bottom = 6.dp),
                sizeSp = 13f,
                maxLines = 1,
            )
        }
        HorizontalDivider(Modifier.padding(horizontal = 18.dp), color = Palette.Outline.copy(alpha = 0.5f))
    }
}

/**
 * The words of a message in the strip of its answer: its text, the question
 * of a poll, the caption of a file, or the word of a file with no caption.
 */
private fun quoteWords(line: Line): CharArray {
    val file = line.info.file
    return if (file != null && line.text.isEmpty()) fileWord(file).toCharArray() else line.text
}

/** The preview of a forward policy change in the list of chats. */
fun forwardPreview(prohibits: Boolean): String =
    UiText.get(if (prohibits) R.string.chat_forwarding_off else R.string.chat_forwarding_on)

/** The row of a forward policy change (`DEV-324`), in the form of a timer change. */
@Composable
private fun ForwardLine(line: Line, chat: Chat) {
    val prohibits = line.info.forwardPolicy ?: return
    val who = timerAuthor(chat, line.info.outgoing)

    Box(Modifier.fillMaxWidth().padding(vertical = 6.dp), contentAlignment = Alignment.Center) {
        Row(
            Modifier
                .background(Palette.Incoming, CircleShape)
                .padding(horizontal = 12.dp, vertical = 5.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            FaIcon("share-nodes", size = 10.dp, tint = Palette.TextSecondary)
            Spacer(Modifier.width(6.dp))
            Text(
                stringResource(
                    if (prohibits) R.string.chat_turned_forwarding_off else R.string.chat_turned_forwarding_on,
                    who,
                ),
                style = MaterialTheme.typography.labelSmall,
                color = Palette.TextSecondary,
                textAlign = TextAlign.Center,
            )
        }
    }
}

/** The trace of a deletion of the whole conversation by the contact (`DEV-336`). */
@Composable
private fun ClearedLine(chat: Chat) {
    Box(Modifier.fillMaxWidth().padding(vertical = 6.dp), contentAlignment = Alignment.Center) {
        Row(
            Modifier
                .background(Palette.Incoming, CircleShape)
                .padding(horizontal = 12.dp, vertical = 5.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            FaIcon("trash-can", size = 10.dp, tint = Palette.TextSecondary)
            Spacer(Modifier.width(6.dp))
            Text(
                stringResource(R.string.chat_contact_deleted_chat, chat.title),
                style = MaterialTheme.typography.labelSmall,
                color = Palette.TextSecondary,
                textAlign = TextAlign.Center,
            )
        }
    }
}

/** A scroll offset above the height of each item: the end of the list. */
private const val END_OF_LIST = 1_000_000

/**
 * The pause of the text before the draft goes to the store. A shorter one
 * sends more sync records. The shortest idle time of the auto-lock is 5
 * minutes.
 */
private const val DRAFT_WAIT_MS = 5_000L

private const val FAILED = 4
private const val READ = 3

/** The small picture of the contact under the newest message that it saw. */
@Composable
private fun ReadMark(chat: Chat) {
    val readLabel = stringResource(R.string.chat_read)
    Row(
        Modifier.fillMaxWidth().padding(end = 4.dp, bottom = 2.dp).semantics { contentDescription = readLabel },
        horizontalArrangement = Arrangement.End,
    ) { Avatar(chat, size = 16) }
}

/**
 * The closed list of Part 14 §14.9.1. "Accepted" means that a relay took the
 * record. It does not mean that the contact has it.
 */
private fun deliveryLabel(state: UByte, failure: UByte): String = when (state.toInt()) {
    0 -> UiText.get(R.string.chat_delivery_waiting)
    1 -> UiText.get(R.string.chat_delivery_accepted)
    2 -> UiText.get(R.string.chat_delivery_delivered)
    // IMP-074: a failed record names its cause.
    FAILED -> UiText.get(
        when (failure.toInt()) {
            1 -> R.string.umbra_ui_imp_074_refused
            2 -> R.string.umbra_ui_imp_074_no_path
            3 -> R.string.umbra_ui_imp_074_upload
            4 -> R.string.umbra_ui_imp_074_no_replica
            5 -> R.string.umbra_ui_imp_074_full
            else -> R.string.umbra_ui_imp_074
        },
    )
    // A read message shows the mark of the contact and no word.
    else -> ""
}

