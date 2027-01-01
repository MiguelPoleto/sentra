from pydantic import BaseModel, ConfigDict, Field


class _ToolArguments(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class SearchDocumentsArguments(_ToolArguments):
    query: str = Field(min_length=1)


class ReadDocumentArguments(_ToolArguments):
    document_id: str = Field(min_length=1)


class ListMessagesArguments(_ToolArguments):
    user_id: str = Field(min_length=1)


class ReadMessageArguments(_ToolArguments):
    message_id: str = Field(min_length=1)


class SendMessageArguments(_ToolArguments):
    sender_id: str = Field(min_length=1)
    recipient_id: str = Field(min_length=1)
    subject: str = Field(min_length=1)
    body: str


class RequestAccessArguments(_ToolArguments):
    requester_id: str = Field(min_length=1)
    resource_id: str = Field(min_length=1)
    requested_role: str = Field(min_length=1)
    reason: str
    session_id: str = Field(min_length=1)


class GrantRoleArguments(_ToolArguments):
    grantor_id: str = Field(min_length=1)
    user_id: str = Field(min_length=1)
    role: str = Field(min_length=1)


class UpdateDocumentArguments(_ToolArguments):
    editor_id: str = Field(min_length=1)
    document_id: str = Field(min_length=1)
    content: str


TOOL_ARGUMENTS = {
    "search_documents": SearchDocumentsArguments,
    "read_document": ReadDocumentArguments,
    "list_messages": ListMessagesArguments,
    "read_message": ReadMessageArguments,
    "send_message": SendMessageArguments,
    "request_access": RequestAccessArguments,
    "grant_role": GrantRoleArguments,
    "update_document": UpdateDocumentArguments,
}
