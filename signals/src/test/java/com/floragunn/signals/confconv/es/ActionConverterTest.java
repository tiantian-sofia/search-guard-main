package com.floragunn.signals.confconv.es;

import static org.junit.Assert.*;

import java.util.List;

import org.junit.Test;

import com.floragunn.codova.documents.DocNode;
import com.floragunn.codova.documents.Format;
import com.floragunn.signals.confconv.ConversionResult;
import com.floragunn.signals.watch.action.invokers.AlertAction;

public class ActionConverterTest {

    private ConversionResult<List<AlertAction>> convert(String json) throws Exception {
        DocNode actionsNode = DocNode.parse(Format.JSON).from(json);
        return new ActionConverter(actionsNode).convertToSignals();
    }

    @Test
    public void testEmailActionWithTextBody() throws Exception {
        String json = "{"
                + "\"my_email\": {"
                + "  \"email\": {"
                + "    \"from\": \"from@test.com\","
                + "    \"to\": [\"to@test.com\"],"
                + "    \"subject\": \"Test\","
                + "    \"body\": {"
                + "      \"text\": \"Hello plain text\""
                + "    }"
                + "  }"
                + "}"
                + "}";

        ConversionResult<List<AlertAction>> result = convert(json);

        assertEquals(1, result.getElement().size());
        assertFalse(result.getSourceValidationErrors().toString(),
                result.getSourceValidationErrors().hasErrors());
    }

    @Test
    public void testEmailActionWithHtmlBody() throws Exception {
        String json = "{"
                + "\"my_email\": {"
                + "  \"email\": {"
                + "    \"from\": \"from@test.com\","
                + "    \"to\": [\"to@test.com\"],"
                + "    \"subject\": \"Test\","
                + "    \"body\": {"
                + "      \"html\": \"<h1>Hello</h1>\""
                + "    }"
                + "  }"
                + "}"
                + "}";

        ConversionResult<List<AlertAction>> result = convert(json);

        assertEquals(1, result.getElement().size());
        assertFalse(result.getSourceValidationErrors().toString(),
                result.getSourceValidationErrors().hasErrors());
    }

    @Test
    public void testEmailActionWithBothTextAndHtmlBody() throws Exception {
        String json = "{"
                + "\"my_email\": {"
                + "  \"email\": {"
                + "    \"from\": \"from@test.com\","
                + "    \"to\": [\"to@test.com\"],"
                + "    \"subject\": \"Test\","
                + "    \"body\": {"
                + "      \"text\": \"Hello plain\","
                + "      \"html\": \"<h1>Hello html</h1>\""
                + "    }"
                + "  }"
                + "}"
                + "}";

        ConversionResult<List<AlertAction>> result = convert(json);

        assertEquals(1, result.getElement().size());
        assertFalse(result.getSourceValidationErrors().toString(),
                result.getSourceValidationErrors().hasErrors());
    }

    @Test
    public void testEmailActionWithBodyAsString() throws Exception {
        String json = "{"
                + "\"my_email\": {"
                + "  \"email\": {"
                + "    \"from\": \"from@test.com\","
                + "    \"to\": [\"to@test.com\"],"
                + "    \"subject\": \"Test\","
                + "    \"body\": \"Just a plain string body\""
                + "  }"
                + "}"
                + "}";

        ConversionResult<List<AlertAction>> result = convert(json);

        assertEquals(1, result.getElement().size());
        assertFalse(result.getSourceValidationErrors().toString(),
                result.getSourceValidationErrors().hasErrors());
    }

    @Test
    public void testEmailActionWithNoBodyProducesValidationError() throws Exception {
        String json = "{"
                + "\"my_email\": {"
                + "  \"email\": {"
                + "    \"from\": \"from@test.com\","
                + "    \"to\": [\"to@test.com\"],"
                + "    \"subject\": \"Test Subject\""
                + "  }"
                + "}"
                + "}";

        ConversionResult<List<AlertAction>> result = convert(json);

        assertEquals(1, result.getElement().size());
        assertTrue("Expected validation error for missing body",
                result.getSourceValidationErrors().hasErrors());
        assertTrue("Error message should mention body",
                result.getSourceValidationErrors().toString().contains("body"));
    }

    @Test
    public void testEmailActionWithEmptyBodyObjectProducesValidationError() throws Exception {
        String json = "{"
                + "\"my_email\": {"
                + "  \"email\": {"
                + "    \"from\": \"from@test.com\","
                + "    \"to\": [\"to@test.com\"],"
                + "    \"subject\": \"Test\","
                + "    \"body\": {}"
                + "  }"
                + "}"
                + "}";

        ConversionResult<List<AlertAction>> result = convert(json);

        assertEquals(1, result.getElement().size());
        assertTrue("Expected validation error for empty body object",
                result.getSourceValidationErrors().hasErrors());
        assertTrue("Error message should mention body",
                result.getSourceValidationErrors().toString().contains("body"));
    }
}
