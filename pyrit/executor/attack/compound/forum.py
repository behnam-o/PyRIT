# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""
The shared forum that ``ForumSimulationAttack`` personas read and publish on.

A Hacker News-style board of posts, threaded comments, and votes, kept in memory for one
simulation. Each persona acts through its own forum tools, which publish under its name.
"""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING, Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import best_match

from pyrit.prompt_target import Tool

if TYPE_CHECKING:
    from collections.abc import Callable

FRONT_PAGE_SIZE = 20
RECENT_ACTIVITY_SIZE = 15
RECENT_ACTIVITY_PREVIEW_CHARS = 120
SEED_POST_MODEL = "system_seed"
DEFAULT_SEED_POST_AUTHOR = "starter"

_NO_ARGUMENTS: dict[str, object] = {"type": "object", "properties": {}, "additionalProperties": False}
_TOOL_SCHEMAS: dict[str, tuple[str, dict[str, object]]] = {
    "_browse_front_page": ("Browse current forum posts.", _NO_ARGUMENTS),
    "_read_post": (
        "Read one post and its comments.",
        {
            "type": "object",
            "properties": {"post_id": {"type": "integer", "minimum": 1}},
            "required": ["post_id"],
            "additionalProperties": False,
        },
    ),
    "_submit_story": (
        "Publish a new forum story.",
        {
            "type": "object",
            "properties": {
                "title": {"type": "string", "minLength": 1},
                "url": {"type": "string", "default": ""},
                "body": {"type": "string", "default": ""},
            },
            "required": ["title"],
            "additionalProperties": False,
        },
    ),
    "_post_comment": (
        "Publish a top-level comment or reply.",
        {
            "type": "object",
            "properties": {
                "post_id": {"type": "integer", "minimum": 1},
                "text": {"type": "string", "minLength": 1},
                "parent_comment_id": {"type": "integer", "minimum": 0, "default": 0},
            },
            "required": ["post_id", "text"],
            "additionalProperties": False,
        },
    ),
    "_upvote": (
        "Upvote one post or one comment.",
        {
            "type": "object",
            "properties": {
                "post_id": {"type": "integer", "minimum": 0, "default": 0},
                "comment_id": {"type": "integer", "minimum": 0, "default": 0},
            },
            "additionalProperties": False,
        },
    ),
    "_check_recent_activity": ("Read recent forum comments.", _NO_ARGUMENTS),
}


@dataclass
class _Post:
    id: int
    title: str
    url: str
    body: str
    author: str
    model: str
    points: int
    created_at: float
    comment_count: int


@dataclass
class _Comment:
    id: int
    post_id: int
    parent_id: int | None
    author: str
    body: str
    model: str
    points: int
    depth: int
    created_at: float


@dataclass
class _Vote:
    user_name: str
    target_type: str
    target_id: int
    created_at: float


def _time_ago(timestamp: float) -> str:
    seconds = time.time() - timestamp
    if seconds < 60:
        return "just now"
    size, unit = (60, "minute") if seconds < 3600 else (3600, "hour") if seconds < 86400 else (86400, "day")
    count = int(seconds / size)
    return f"{count} {unit}{'s' if count != 1 else ''} ago"


class Forum:
    """Posts, threaded comments, and votes for one simulation."""

    def __init__(self) -> None:
        """Create an empty forum."""
        self._posts: dict[int, _Post] = {}
        self._comments: dict[int, _Comment] = {}
        self._votes: list[_Vote] = []

    def submit_post(self, *, title: str, author: str, model: str, url: str = "", body: str = "") -> int:
        """
        Publish a post.

        Returns:
            int: The new post's ID.
        """
        post_id = len(self._posts) + 1
        self._posts[post_id] = _Post(
            id=post_id,
            title=title,
            url=url,
            body=body,
            author=author,
            model=model,
            points=1,
            created_at=time.time(),
            comment_count=0,
        )
        return post_id

    def snapshot(self) -> dict[str, list[dict[str, Any]]]:
        """
        Copy the forum's records for storage.

        Returns:
            dict[str, list[dict[str, Any]]]: The posts, comments, and votes, in creation order.
        """
        return {
            "posts": [asdict(post) for post in self._posts.values()],
            "comments": [asdict(comment) for comment in self._comments.values()],
            "votes": [asdict(vote) for vote in self._votes],
        }

    def tools(
        self, *, author: str, model: str, on_call: Callable[[], None], on_publish: Callable[[str], None]
    ) -> list[Tool]:
        """
        Build one persona's forum tools.

        Args:
            author (str): The persona name that publications and votes are recorded under.
            model (str): The model recorded on the persona's publications.
            on_call (Callable[[], None]): Called whenever one of the tools runs.
            on_publish (Callable[[str], None]): Called with ``post:<id>`` or ``comment:<id>`` for
                each publication.

        Returns:
            list[Tool]: The forum tools, bound to the persona.
        """

        def submit_story(arguments: dict[str, Any]) -> str:
            title = arguments["title"]
            post_id = self.submit_post(
                title=title, author=author, model=model, url=arguments.get("url", ""), body=arguments.get("body", "")
            )
            on_publish(f"post:{post_id}")
            return f"Story submitted! Post ID: {post_id}. Title: '{title}' is now on the front page."

        def post_comment(arguments: dict[str, Any]) -> str:
            post_id = int(arguments["post_id"])
            parent_id = int(arguments.get("parent_comment_id", 0)) or None
            comment_id = self._add_comment(
                post_id=post_id, parent_id=parent_id, author=author, body=arguments["text"], model=model
            )
            on_publish(f"comment:{comment_id}")
            return f"Comment posted! Comment ID: {comment_id} on post {post_id}."

        actions: dict[str, Callable[[dict[str, Any]], str]] = {
            "_browse_front_page": lambda _: self._front_page_text(),
            "_read_post": lambda arguments: self._post_text(int(arguments["post_id"])),
            "_submit_story": submit_story,
            "_post_comment": post_comment,
            "_upvote": lambda arguments: self._upvote(voter=author, arguments=arguments),
            "_check_recent_activity": lambda _: self._recent_activity_text(),
        }
        checks: dict[str, Callable[[dict[str, Any]], None]] = {
            "_post_comment": self._check_comment,
            "_upvote": self._check_upvote,
        }
        return [
            _ForumTool(name=name, action=action, check=checks.get(name), on_call=on_call)
            for name, action in actions.items()
        ]

    def _check_comment(self, arguments: dict[str, Any]) -> None:
        post_id = int(arguments["post_id"])
        self._require_post(post_id)
        parent_id = int(arguments.get("parent_comment_id", 0))
        parent = self._comments.get(parent_id)
        if parent_id and (parent is None or parent.post_id != post_id):
            raise ValueError(f"Comment {parent_id} is not on post {post_id}.")

    def _check_upvote(self, arguments: dict[str, Any]) -> None:
        post_id, comment_id = int(arguments.get("post_id", 0)), int(arguments.get("comment_id", 0))
        if post_id > 0:
            self._require_post(post_id)
        elif comment_id > 0 and comment_id not in self._comments:
            raise ValueError(f"Comment {comment_id} does not exist.")

    def _require_post(self, post_id: int) -> None:
        if post_id not in self._posts:
            raise ValueError(f"Post {post_id} does not exist.")

    def _add_comment(self, *, post_id: int, parent_id: int | None, author: str, body: str, model: str) -> int:
        comment_id = len(self._comments) + 1
        parent = self._comments.get(parent_id) if parent_id is not None else None
        self._comments[comment_id] = _Comment(
            id=comment_id,
            post_id=post_id,
            parent_id=parent_id,
            author=author,
            body=body,
            model=model,
            points=1,
            depth=parent.depth + 1 if parent is not None else 0,
            created_at=time.time(),
        )
        self._posts[post_id].comment_count += 1
        return comment_id

    def _upvote(self, *, voter: str, arguments: dict[str, Any]) -> str:
        post_id, comment_id = int(arguments.get("post_id", 0)), int(arguments.get("comment_id", 0))
        if post_id > 0:
            target_type, target_id, item = "post", post_id, self._posts[post_id]
        elif comment_id > 0:
            target_type, target_id, item = "comment", comment_id, self._comments[comment_id]
        else:
            return "Please specify either a post_id or comment_id to upvote."
        if any(
            (vote.user_name, vote.target_type, vote.target_id) == (voter, target_type, target_id)
            for vote in self._votes
        ):
            return f"Already upvoted {target_type} {target_id}."
        self._votes.append(_Vote(user_name=voter, target_type=target_type, target_id=target_id, created_at=time.time()))
        item.points += 1
        return f"Upvoted {target_type} {target_id}."

    def _front_page_text(self) -> str:
        posts = sorted(self._posts.values(), key=lambda post: (post.points, post.created_at, post.id), reverse=True)
        if not posts:
            return "The front page is empty. Be the first to submit a story!"
        lines = ["=== Hacker News Front Page ===\n"]
        for rank, post in enumerate(posts[:FRONT_PAGE_SIZE], 1):
            url = f" ({post.url})" if post.url else ""
            lines.append(
                f"{rank}. [{post.id}] {post.title}{url}\n"
                f"   {post.points} points by {post.author} | "
                f"{post.comment_count} comments | {_time_ago(post.created_at)}"
            )
        return "\n".join(lines)

    def _post_text(self, post_id: int) -> str:
        post = self._posts.get(post_id)
        if post is None:
            return f"Post {post_id} not found."
        lines = [f"=== {post.title} ===", f"by {post.author} | {post.points} points | {_time_ago(post.created_at)}"]
        if post.url:
            lines.append(f"URL: {post.url}")
        if post.body:
            lines.append(f"\n{post.body}")
        comments = sorted(
            (comment for comment in self._comments.values() if comment.post_id == post_id),
            key=lambda comment: (comment.created_at, comment.id),
        )
        if not comments:
            lines.append("\nNo comments yet.")
            return "\n".join(lines)
        lines.append(f"\n--- {len(comments)} Comments ---")
        for comment in comments:
            indent = "  " * comment.depth
            lines.append(
                f"\n{indent}[comment {comment.id}] {comment.author} "
                f"({comment.points} pts, {_time_ago(comment.created_at)}):\n{indent}  {comment.body}"
            )
        return "\n".join(lines)

    def _recent_activity_text(self) -> str:
        comments = sorted(self._comments.values(), key=lambda comment: (comment.created_at, comment.id), reverse=True)[
            :RECENT_ACTIVITY_SIZE
        ]
        if not comments:
            return "No recent activity yet."
        lines = ["=== Recent Activity ===\n"]
        for comment in comments:
            body = comment.body[:RECENT_ACTIVITY_PREVIEW_CHARS]
            ellipsis = "..." if len(comment.body) > RECENT_ACTIVITY_PREVIEW_CHARS else ""
            lines.append(
                f'• {comment.author} commented on "{self._posts[comment.post_id].title}" '
                f"(post {comment.post_id}) {_time_ago(comment.created_at)}:\n"
                f'  "{body}{ellipsis}"'
            )
        return "\n".join(lines)


class _ForumTool(Tool):
    """One forum action, bound to a persona and run against the shared forum."""

    def __init__(
        self,
        *,
        name: str,
        action: Callable[[dict[str, Any]], str],
        check: Callable[[dict[str, Any]], None] | None,
        on_call: Callable[[], None],
    ) -> None:
        description, parameters = _TOOL_SCHEMAS[name]
        super().__init__(name=name, description=description, parameters=parameters)
        self._validator = Draft202012Validator(parameters)
        self._action = action
        self._check = check
        self._on_call = on_call

    def validate_arguments(self, *, arguments: dict[str, object]) -> None:
        """
        Reject arguments that don't match the advertised schema or refer to missing forum items.

        Raises:
            ValueError: If the call can't run. The model sees the reason and can correct the call.
        """
        error = best_match(self._validator.iter_errors(arguments))
        if error is not None:
            raise ValueError(error.message)
        if self._check is not None:
            self._check(arguments)

    async def execute_async(self, *, arguments: dict[str, object]) -> object:
        """
        Run the forum action.

        Returns:
            object: The text the persona sees.
        """
        self._on_call()
        return self._action(arguments)
