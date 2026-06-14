package com.floragunn.signals.confconv.es;

import java.util.List;

import org.junit.Assert;
import org.junit.Test;

import com.floragunn.codova.documents.DocNode;
import com.floragunn.codova.validation.ValidationErrors;
import com.floragunn.signals.confconv.ConversionResult;
import com.floragunn.signals.watch.action.invokers.AlertAction;

public class ActionConverterTest {

    private static DocNode emailAction(DocNode emailNode) {
        return DocNode.of("test_email", DocNode.of("email", emailNode));
    }

    private ConversionResult<List<AlertAction>> convert(DocNode actionsNode) {
        return new ActionConverter(actionsNode).convertToSignals();
    }

    @Test
    public void testEmailWithTextAndHtmlBody() {
        DocNode actions = emailAction(DocNode.of(
                "to", DocNode.array("user@example.com"),
                "subject", "Test",
                "body", DocNode.of("text", "plain body", "html", "<b>html body</b>")
        ));

        ConversionResult<List<AlertAction>> result = convert(actions);

        Assert.assertFalse("Should have no validation errors when both text and html body are present",
                result.getSourceValidationErrors().hasErrors());
    }

    @Test
    public void testEmailWithNoBody() {
        DocNode actions = emailAction(DocNode.of(
                "to", DocNode.array("user@example.com"),
                "subject", "Test"
        ));

        ConversionResult<List<AlertAction>> result = convert(actions);

        Assert.assertTrue("Should have validation error when body is missing",
                result.getSourceValidationErrors().hasErrors());
        Assert.assertTrue("Error message should mention body",
                result.getSourceValidationErrors().toDebugString().contains("body"));
    }

    @Test
    public void testEmailWithTextBodyOnly() {
        DocNode actions = emailAction(DocNode.of(
                "to", DocNode.array("user@example.com"),
                "subject", "Test",
                "body", DocNode.of("text", "plain body")
        ));

        ConversionResult<List<AlertAction>> result = convert(actions);

        Assert.assertFalse("Should have no validation errors when text body is present",
                result.getSourceValidationErrors().hasErrors());
    }

    @Test
    public void testEmailWithHtmlBodyOnly() {
        DocNode actions = emailAction(DocNode.of(
                "to", DocNode.array("user@example.com"),
                "subject", "Test",
                "body", DocNode.of("html", "<b>html body</b>")
        ));

        ConversionResult<List<AlertAction>> result = convert(actions);

        Assert.assertFalse("Should have no validation errors when html body is present",
                result.getSourceValidationErrors().hasErrors());
    }

    @Test
    public void testEmailWithEmptyMapBody() {
        DocNode actions = emailAction(DocNode.of(
                "to", DocNode.array("user@example.com"),
                "subject", "Test",
                "body", DocNode.of("unrelated", "value")
        ));

        ConversionResult<List<AlertAction>> result = convert(actions);

        Assert.assertTrue("Should have validation error when body map has neither text nor html",
                result.getSourceValidationErrors().hasErrors());
        Assert.assertTrue("Error message should mention body",
                result.getSourceValidationErrors().toDebugString().contains("body"));
    }

    @Test
    public void testEmailWithStringBody() {
        DocNode actions = emailAction(DocNode.of(
                "to", DocNode.array("user@example.com"),
                "subject", "Test",
                "body", "plain string body"
        ));

        ConversionResult<List<AlertAction>> result = convert(actions);

        Assert.assertFalse("Should have no validation errors when body is a plain string",
                result.getSourceValidationErrors().hasErrors());
    }
}
